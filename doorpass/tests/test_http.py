import json

from odoo.tests import HttpCase, tagged

from .common import DoorPassTestMixin


@tagged('post_install', '-at_install', 'doorpass')
class TestDoorPassHttp(DoorPassTestMixin, HttpCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls._doorpass_setup()
        cls.device, cls.token = cls._doorpass_paired_device('Main Gate')

    def api(self, path, body=None, token=None):
        headers = {'Content-Type': 'application/json'}
        if token is not False:
            headers['Authorization'] = 'Bearer %s' % (token or self.token)
        url = '/doorpass/api/v1' + path
        if body is None:
            return self.url_open(url, headers=headers)
        return self.url_open(url, data=json.dumps(body), headers=headers)

    def test_scanner_shell(self):
        res = self.url_open('/doorpass/scanner?event_id=%s' % self.event.id)
        self.assertEqual(res.status_code, 200)
        self.assertIn('DoorPass Scanner', res.text)
        self.assertIn('/doorpass/static/src/scanner/scanner.js', res.text)
        self.assertIn('/doorpass/manifest.json', res.text)
        self.assertNotIn(self.event._doorpass_secret(), res.text)
        self.assertEqual(self.url_open('/doorpass/static/src/scanner/scanner.js').status_code, 200)
        self.assertEqual(self.url_open('/doorpass/static/src/scanner/qr-fallback.js').status_code, 200)

    def test_service_worker_and_manifest(self):
        sw = self.url_open('/doorpass/sw.js')
        self.assertEqual(sw.status_code, 200)
        self.assertEqual(sw.headers.get('Service-Worker-Allowed'), '/doorpass/')
        self.assertIn('javascript', sw.headers.get('Content-Type'))
        self.assertIn('DOORPASS_PRECACHE', sw.text)
        manifest = self.url_open('/doorpass/manifest.json')
        self.assertEqual(manifest.status_code, 200)
        data = manifest.json()
        self.assertEqual(data['scope'], '/doorpass/')
        self.assertEqual(data['start_url'], '/doorpass/scanner')
        self.assertEqual(data['display'], 'standalone')

    def test_ticket_pass(self):
        res = self.url_open(self.reg_ada.doorpass_pass_url)
        self.assertEqual(res.status_code, 200)
        self.assertIn('Ada Quill', res.text)
        self.assertIn('Lumen Harbour Festival', res.text)
        self.assertIn('Standard', res.text)
        self.assertIn('data:image/png;base64,', res.text)
        self.assertEqual(res.headers.get('X-Robots-Tag'), 'noindex, nofollow')
        self.assertEqual(self.url_open('/doorpass/ticket/not-a-real-token-at-all').status_code, 404)

    def test_pair_endpoint(self):
        self.assertEqual(self.api('/pair', {'code': 'ZZZZZZZZ'}, token=False).status_code, 401)
        self.assertEqual(self.api('/pair', {}, token=False).status_code, 400)
        device = self.Device.create({'name': 'Box Office'})
        self.device.action_revoke()
        device.action_generate_pairing_code()
        res = self.api('/pair', {'code': device.pairing_code, 'operator': 'Mika'}, token=False)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertTrue(data['token'].startswith('dpd_'))
        self.assertEqual(data['device']['name'], 'Box Office')
        self.assertIn(self.event.id, [e['id'] for e in data['events']])
        self.assertEqual(self.api('/events', token=data['token']).status_code, 200)

    def test_pair_refused_when_a_device_is_active(self):
        spare = self.Device.create({'name': 'Spare Phone'})
        self.device.action_revoke()
        spare.action_generate_pairing_code()
        self.device.state = 'active'  # the old phone came back before the spare was paired
        res = self.api('/pair', {'code': spare.pairing_code}, token=False)
        self.assertEqual(res.status_code, 409)
        self.assertEqual(res.json()['error'], 'device_limit')

    def test_auth_and_scoping(self):
        self.assertEqual(self.api('/events', token=False).status_code, 401)
        self.assertEqual(self.api('/events', token='dpd_invalid_token_value').status_code, 401)
        events = self.api('/events').json()['events']
        self.assertIn(self.event.id, [e['id'] for e in events])
        self.other_event.doorpass_enabled = False
        self.assertEqual(self.api('/events/%s/snapshot' % self.other_event.id).status_code, 403)
        self.assertEqual(self.api('/events/%s/stats' % self.other_event.id).status_code, 403)
        self.assertEqual(self.api('/sync', {'event_id': self.other_event.id, 'events': []}).status_code, 403)
        self.assertEqual(self.api('/events/999999/snapshot').status_code, 403)

    def test_snapshot(self):
        res = self.api('/events/%s/snapshot' % self.event.id)
        self.assertEqual(res.status_code, 200)
        self.assertEqual(res.headers.get('Cache-Control'), 'no-store')
        data = res.json()
        self.assertEqual(data['event']['policy'], 'single')
        self.assertEqual(data['device']['name'], 'Main Gate')
        self.assertEqual(data['signing']['alg'], 'HS256')
        self.assertEqual(data['signing']['key'], self.event._doorpass_secret())
        self.assertEqual(len(data['tickets']), 3)
        self.assertEqual({t['name'] for t in data['tiers']}, {'Standard', 'VIP Weekend'})
        self.event.doorpass_allow_offline_sync = False
        online = self.api('/events/%s/snapshot' % self.event.id).json()
        self.assertTrue(online['online_only'])
        self.assertNotIn('signing', online)
        self.assertEqual(online['tickets'], [])

    def test_sync_and_stats(self):
        body = {'event_id': self.event.id, 'since': None, 'events': [
            {'client_event_id': 'http-1', 'token': self.reg_ada.doorpass_qr_payload,
             'scanned_at': '2026-06-01T09:00:00Z', 'direction': 'in', 'offline': True},
            {'client_event_id': 'http-2', 'token': 'DP1.forged.payload', 'scanned_at': '2026-06-01T09:01:00Z'},
        ]}
        res = self.api('/sync', body)
        self.assertEqual(res.status_code, 200)
        data = res.json()
        self.assertEqual([r['result'] for r in data['results']], ['accepted', 'invalid'])
        self.assertTrue(data['cursor'])
        changed = {row['token']: row for row in data['changes']}
        self.assertEqual(changed[self.reg_ada.doorpass_token]['state'], 'done')
        replay = self.api('/sync', body).json()
        self.assertTrue(all(r['replayed'] for r in replay['results']))
        self.assertEqual(self.reg_ada.doorpass_scan_count, 1)
        stats = self.api('/events/%s/stats' % self.event.id).json()
        self.assertEqual(stats['checked_in'], 1)
        self.assertEqual(stats['total'], 3)
        self.assertEqual(stats['accepted_scans'], 1)
        self.assertEqual(stats['rejected_scans'], 1)
        self.assertEqual(self.api('/sync', {'event_id': self.event.id, 'events': 'nope'}).status_code, 400)

    def test_revoked_device_is_locked_out(self):
        self.device.action_revoke()
        self.assertEqual(self.api('/events').status_code, 401)
        self.assertEqual(self.api('/sync', {'event_id': self.event.id, 'events': []}).status_code, 401)
