from datetime import datetime, timedelta

from odoo import fields
from odoo.tests import tagged
from odoo.tests.common import TransactionCase

from ..models.doorpass_scan_log import parse_scanned_at
from .common import DoorPassTestMixin


@tagged('post_install', '-at_install', 'doorpass')
class TestDoorPassSync(DoorPassTestMixin, TransactionCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls._doorpass_setup()
        cls.north, _raw = cls._doorpass_paired_device('North Gate')

    def item(self, registration, cid, at, direction='in'):
        return {'client_event_id': cid, 'token': registration.doorpass_qr_payload,
                'scanned_at': at, 'direction': direction, 'offline': True}

    def test_batch_upload_marks_attended(self):
        res = self.Log._doorpass_sync(self.north, self.event, [
            self.item(self.reg_ada, 'n-1', '2026-06-01T09:00:00Z'),
            self.item(self.reg_cy, 'n-2', '2026-06-01T09:00:05Z'),
        ])
        self.assertEqual(res['received'], 2)
        self.assertEqual([r['result'] for r in res['results']], ['accepted', 'accepted'])
        self.assertEqual((self.reg_ada | self.reg_cy).mapped('state'), ['done', 'done'])
        self.assertEqual(self.reg_ada.doorpass_last_scan_at, datetime(2026, 6, 1, 9, 0, 0))
        self.assertEqual(self.north.scan_count, 2)
        self.assertTrue(self.north.last_sync_at)
        self.assertEqual(res['stats']['checked_in'], 2)
        self.assertTrue(all(log.offline for log in self.Log.search([('device_id', '=', self.north.id)])))

    def test_idempotent_replay(self):
        batch = [self.item(self.reg_ada, 'replay-1', '2026-06-01T09:00:00Z')]
        first = self.Log._doorpass_sync(self.north, self.event, batch)
        again = self.Log._doorpass_sync(self.north, self.event, batch)
        self.assertFalse(first['results'][0]['replayed'])
        self.assertTrue(again['results'][0]['replayed'])
        self.assertEqual(again['results'][0]['result'], 'accepted')
        self.assertEqual(self.Log.search_count([('client_event_id', '=', 'replay-1')]), 1)
        self.assertEqual(self.reg_ada.doorpass_scan_count, 1)

    def test_offline_scan_earlier_than_desk_checkin_wins(self):
        # The box office checked Ada in by hand; the gate had scanned her earlier while offline.
        self.reg_ada.action_doorpass_manual_checkin()
        desk = self.reg_ada.doorpass_checkin_ids
        earlier = fields.Datetime.to_string(desk.scanned_at - timedelta(minutes=10)).replace(' ', 'T') + 'Z'
        res = self.Log._doorpass_sync(self.north, self.event, [self.item(self.reg_ada, 'gate-early', earlier)])
        self.assertEqual(res['results'][0]['result'], 'accepted')
        self.assertTrue(res['results'][0]['conflict'])
        self.assertEqual(desk.result, 'duplicate')
        self.assertIn('North Gate', desk.note)
        self.assertEqual(self.reg_ada.doorpass_scan_count, 1)
        # A later duplicate from the gate stays a duplicate.
        res2 = self.Log._doorpass_sync(self.north, self.event, [self.item(self.reg_ada, 'gate-late', '2026-01-01T00:00:00Z')])
        self.assertEqual(res2['results'][0]['result'], 'duplicate')

    def test_batch_is_applied_in_scan_order(self):
        res = self.Log._doorpass_sync(self.north, self.event, [
            self.item(self.reg_cy, 'o-2', '2026-06-01T11:00:00Z'),
            self.item(self.reg_cy, 'o-1', '2026-06-01T10:00:00Z'),
        ])
        by_id = {r['client_event_id']: r['result'] for r in res['results']}
        self.assertEqual(by_id, {'o-1': 'accepted', 'o-2': 'duplicate'})

    def test_delta_changes(self):
        res = self.Log._doorpass_sync(self.north, self.event, [])
        tokens = {row['token'] for row in res['changes']}
        self.assertEqual(tokens, set((self.reg_ada | self.reg_bo | self.reg_cy).mapped('doorpass_token')))
        self.assertNotIn(self.reg_other.doorpass_token, tokens)
        future = fields.Datetime.to_string(fields.Datetime.now() + timedelta(hours=1))
        self.assertEqual(self.Log._doorpass_sync(self.north, self.event, [], since=future)['changes'], [])
        self.assertTrue(res['cursor'])

    def test_parse_scanned_at(self):
        now = datetime(2026, 6, 1, 12, 0, 0)
        self.assertEqual(parse_scanned_at('2026-06-01T09:30:00.250Z', now), datetime(2026, 6, 1, 9, 30, 0, 250000))
        self.assertEqual(parse_scanned_at('2026-06-01T13:30:00+04:00', now), datetime(2026, 6, 1, 9, 30, 0))
        self.assertEqual(parse_scanned_at(1780306200000, now), datetime(2026, 6, 1, 9, 30, 0))
        self.assertEqual(parse_scanned_at('garbage', now), now)
        self.assertEqual(parse_scanned_at('2030-01-01T00:00:00Z', now), now)
