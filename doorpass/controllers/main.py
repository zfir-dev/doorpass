import base64
import json

from odoo import fields, http
from odoo.exceptions import UserError
from odoo.http import request
from odoo.tools import file_open
from odoo.tools.misc import format_datetime

from ..models import signer
from ..models.doorpass_scan_log import CURSOR_OVERLAP

ASSET_VERSION = '1.0.1'
SCOPE = '/doorpass/'
STATIC = '/doorpass/static/src/scanner/'
PRECACHE = [
    '/doorpass/scanner',
    '/doorpass/manifest.json',
    STATIC + 'scanner.css?v=' + ASSET_VERSION,
    STATIC + 'scanner.js?v=' + ASSET_VERSION,
    STATIC + 'qr-fallback.js?v=' + ASSET_VERSION,
    '/doorpass/static/src/img/icon.svg',
]
STATE_LABELS = {'draft': 'Unconfirmed', 'open': 'Registered', 'done': 'Checked in', 'cancel': 'Cancelled'}
NO_STORE = [('Cache-Control', 'no-store'), ('X-Content-Type-Options', 'nosniff')]


class DoorPassController(http.Controller):

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _json(self, data, status=200):
        return request.make_json_response(data, headers=NO_STORE, status=status)

    def _error(self, status, code, message):
        return self._json({'error': code, 'message': message}, status=status)

    def _body(self):
        try:
            data = json.loads(request.httprequest.get_data(as_text=True) or '{}')
        except ValueError:
            return None
        return data if isinstance(data, dict) else None

    def _device(self):
        header = request.httprequest.headers.get('Authorization', '')
        if not header.startswith('Bearer '):
            return request.env['doorpass.device'].sudo().browse()
        return request.env['doorpass.device'].sudo()._doorpass_authenticate(header[7:])

    def _scoped_event(self, device, event_id):
        event = request.env['event.event'].sudo().browse(int(event_id or 0)).exists()
        if not event or not device._doorpass_allows(event):
            return None
        return event

    # ------------------------------------------------------------------
    # Scanner app (PWA)
    # ------------------------------------------------------------------

    @http.route('/doorpass/scanner', type='http', auth='public', methods=['GET'], sitemap=False)
    def scanner(self, **kw):
        edition = request.env['doorpass.edition.mixin'].sudo()
        is_pro = edition._doorpass_is_pro()
        config = {
            'apiUrl': '/doorpass/api/v1',
            'scope': SCOPE,
            'swUrl': '/doorpass/sw.js',
            'fallbackUrl': STATIC + 'qr-fallback.js?v=' + ASSET_VERSION,
            'version': ASSET_VERSION,
            'pro': is_pro,
        }
        response = request.render('doorpass.scanner_page', {
            'config_json': json.dumps(config),
            'is_pro': is_pro,
            'upgrade_url': edition._doorpass_upgrade_url(),
            'static_url': STATIC,
            'asset_version': ASSET_VERSION,
        })
        response.headers['Cache-Control'] = 'no-cache'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        return response

    @http.route('/doorpass/sw.js', type='http', auth='public', methods=['GET'], sitemap=False)
    def service_worker(self, **kw):
        with file_open('doorpass/static/src/scanner/sw-template.js') as fh:
            template = fh.read()
        head = 'const DOORPASS_CACHE=%s;const DOORPASS_PRECACHE=%s;\n' % (
            json.dumps('doorpass-shell-' + ASSET_VERSION), json.dumps(PRECACHE))
        return request.make_response(head + template, headers=[
            ('Content-Type', 'application/javascript; charset=utf-8'),
            ('Service-Worker-Allowed', SCOPE),
            ('Cache-Control', 'no-cache'),
            ('X-Content-Type-Options', 'nosniff'),
        ])

    @http.route('/doorpass/manifest.json', type='http', auth='public', methods=['GET'], sitemap=False)
    def web_manifest(self, **kw):
        manifest = {
            'name': 'DoorPass Scanner',
            'short_name': 'DoorPass',
            'description': 'Offline QR check-in for Odoo Events',
            'id': '/doorpass/scanner',
            'start_url': '/doorpass/scanner',
            'scope': SCOPE,
            'display': 'standalone',
            'orientation': 'portrait',
            'background_color': '#0f172a',
            'theme_color': '#0f172a',
            'icons': [
                {'src': '/doorpass/static/src/img/icon-192.png', 'sizes': '192x192', 'type': 'image/png'},
                {'src': '/doorpass/static/src/img/icon-512.png', 'sizes': '512x512', 'type': 'image/png'},
                {'src': '/doorpass/static/src/img/icon.svg', 'sizes': 'any', 'type': 'image/svg+xml'},
            ],
        }
        return request.make_response(json.dumps(manifest), headers=[
            ('Content-Type', 'application/manifest+json; charset=utf-8'),
            ('Cache-Control', 'no-cache'),
        ])

    # ------------------------------------------------------------------
    # Attendee pass
    # ------------------------------------------------------------------

    @http.route('/doorpass/ticket/<string:token>', type='http', auth='public', methods=['GET'], sitemap=False)
    def ticket_pass(self, token, **kw):
        registration = request.env['event.registration'].sudo().search(
            [('doorpass_token', '=', token or '')], limit=1) if len(token or '') >= 16 else None
        if not registration or not registration.event_id.doorpass_enabled:
            return request.not_found()
        event = registration.event_id
        payload = registration.doorpass_qr_payload
        png = request.env['ir.actions.report'].barcode('QR', payload, width=600, height=600)
        tz = event.date_tz or 'UTC'
        response = request.render('doorpass.ticket_page', {
            'registration': registration,
            'event': event,
            'payload': payload,
            'qr_src': 'data:image/png;base64,' + base64.b64encode(png).decode(),
            'date_begin': format_datetime(request.env, event.date_begin, tz=tz, dt_format='EEE d MMM y, HH:mm'),
            'date_end': format_datetime(request.env, event.date_end, tz=tz, dt_format='EEE d MMM y, HH:mm'),
            'tz': tz,
            'state_label': STATE_LABELS.get(registration.state, registration.state),
            'checked_in': registration.doorpass_scan_count > 0,
            'last_scan': registration.doorpass_last_scan_at and format_datetime(
                request.env, registration.doorpass_last_scan_at, tz=tz, dt_format='d MMM, HH:mm'),
            'location': event.address_id.display_name if event.address_id else '',
        })
        response.headers['Cache-Control'] = 'no-store'
        response.headers['X-Robots-Tag'] = 'noindex, nofollow'
        response.headers['Referrer-Policy'] = 'no-referrer'
        return response

    # ------------------------------------------------------------------
    # Device API
    # ------------------------------------------------------------------

    @http.route('/doorpass/api/v1/pair', type='http', auth='public', methods=['POST'], csrf=False,
                save_session=False, sitemap=False)
    def api_pair(self, **kw):
        body = self._body()
        if body is None or not body.get('code'):
            return self._error(400, 'bad_request', 'Send {"code": "<pairing code>"}.')
        try:
            device, raw = request.env['doorpass.device'].sudo()._doorpass_pair(
                body.get('code'), operator_name=body.get('operator'),
                user_agent=request.httprequest.headers.get('User-Agent'))
        except UserError as error:
            return self._error(409, 'device_limit', str(error))
        if not device:
            return self._error(401, 'invalid_code', 'This pairing code is invalid or has expired.')
        return self._json({
            'token': raw,
            'token_type': 'Bearer',
            'device': device._doorpass_public(),
            'events': [event._doorpass_api_payload() for event in device._doorpass_events()],
        })

    @http.route('/doorpass/api/v1/events', type='http', auth='public', methods=['GET'], csrf=False,
                save_session=False, sitemap=False)
    def api_events(self, **kw):
        device = self._device()
        if not device:
            return self._error(401, 'unauthorized', 'Missing, invalid or revoked device token.')
        return self._json({
            'device': device._doorpass_public(),
            'events': [event._doorpass_api_payload() for event in device._doorpass_events()],
        })

    @http.route('/doorpass/api/v1/events/<int:event_id>/snapshot', type='http', auth='public', methods=['GET'],
                csrf=False, save_session=False, sitemap=False)
    def api_snapshot(self, event_id, **kw):
        device = self._device()
        if not device:
            return self._error(401, 'unauthorized', 'Missing, invalid or revoked device token.')
        event = self._scoped_event(device, event_id)
        if not event:
            return self._error(403, 'forbidden', 'This device is not allowed to scan this event.')
        Log = request.env['doorpass.scan.log'].sudo()
        now = fields.Datetime.now()
        data = {
            'event': event._doorpass_api_payload(),
            'device': device._doorpass_public(),
            'tiers': event._doorpass_snapshot_tiers(),
            'online_only': not event.doorpass_allow_offline_sync,
            'cursor': fields.Datetime.to_string(now - CURSOR_OVERLAP),
            'generated_at': fields.Datetime.to_string(now),
            'stats': Log._doorpass_stats(event),
        }
        if event.doorpass_allow_offline_sync:
            data['signing'] = {'alg': 'HS256', 'prefix': signer.PREFIX, 'key': event._doorpass_secret()}
            registrations = request.env['event.registration'].sudo().search(
                [('event_id', '=', event.id), ('state', '!=', 'cancel')])
            data['tickets'] = [registration._doorpass_snapshot_row() for registration in registrations]
        else:
            data['tickets'] = []
        device.last_sync_at = now
        return self._json(data)

    @http.route('/doorpass/api/v1/sync', type='http', auth='public', methods=['POST'], csrf=False,
                save_session=False, sitemap=False)
    def api_sync(self, **kw):
        device = self._device()
        if not device:
            return self._error(401, 'unauthorized', 'Missing, invalid or revoked device token.')
        body = self._body()
        if body is None:
            return self._error(400, 'bad_request', 'Invalid JSON body.')
        event = self._scoped_event(device, body.get('event_id'))
        if not event:
            return self._error(403, 'forbidden', 'This device is not allowed to scan this event.')
        items = body.get('events') or []
        if not isinstance(items, list):
            return self._error(400, 'bad_request', '"events" must be a list.')
        if len(items) > 500:
            return self._error(413, 'too_many', 'Send at most 500 scans per request.')
        return self._json(request.env['doorpass.scan.log'].sudo()._doorpass_sync(
            device, event, items, since=body.get('since')))

    @http.route('/doorpass/api/v1/events/<int:event_id>/stats', type='http', auth='public', methods=['GET'],
                csrf=False, save_session=False, sitemap=False)
    def api_stats(self, event_id, **kw):
        device = self._device()
        if not device:
            return self._error(401, 'unauthorized', 'Missing, invalid or revoked device token.')
        event = self._scoped_event(device, event_id)
        if not event:
            return self._error(403, 'forbidden', 'This device is not allowed to scan this event.')
        return self._json(request.env['doorpass.scan.log'].sudo()._doorpass_stats(event))
