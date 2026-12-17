import json

from odoo.exceptions import UserError
from odoo.tests import HttpCase, tagged
from odoo.tests.common import TransactionCase

from .common import DoorPassTestMixin

UPGRADE_URL = 'https://doorpass.zfir.dev'


class DoorPassEditionMixin(DoorPassTestMixin):

    @classmethod
    def _pro_installed(cls):
        return bool(cls.env['ir.module.module'].sudo().search_count(
            [('name', '=', 'doorpass_pro'), ('state', 'in', ('installed', 'to upgrade'))]))


@tagged('post_install', '-at_install', 'doorpass')
class TestDoorPassEdition(DoorPassEditionMixin, TransactionCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls._doorpass_setup()
        cls.pro = cls._pro_installed()

    def test_is_pro_follows_module_state(self):
        self.assertEqual(self.env['doorpass.edition.mixin']._doorpass_is_pro(), self.pro)
        device = self.Device.create({'name': 'Edition Gate'})
        upgrade = self.env['doorpass.pro.upgrade'].with_user(self.officer).create({})
        for record in (device, self.event, upgrade):
            self.assertEqual(record.doorpass_is_pro, self.pro, record._name)
        if not self.pro:
            self.assertFalse(device.doorpass_is_pro)
            self.assertFalse(self.event.doorpass_is_pro)

    def test_is_pro_can_be_overridden(self):
        self.patch(type(self.env['doorpass.device']), '_doorpass_is_pro', lambda self: True)
        device = self.Device.create({'name': 'Override Gate'})
        self.assertTrue(device.doorpass_is_pro)

    def test_device_limit_message_mentions_pro(self):
        if self.Device._doorpass_device_limit() != 1:
            self.skipTest('DoorPass Pro licence active: no device limit')
        self._doorpass_paired_device('Main Gate')
        second = self.Device.create({'name': 'Side Gate'})
        with self.assertRaises(UserError) as caught:
            second.action_generate_pairing_code()
        message = str(caught.exception)
        self.assertIn('1 active scanner device', message)
        if self.pro:
            self.assertIn('licence', message)
            self.assertNotIn(UPGRADE_URL, message)
        else:
            self.assertIn('DoorPass Lite', message)
            self.assertIn('DoorPass Pro (%s)' % UPGRADE_URL, message)
            self.assertIn('unlimited scanner devices', message)

    def test_upgrade_menu_hidden_with_pro(self):
        menu = self.env.ref('doorpass.menu_doorpass_pro_upgrade')
        visible = self.env['ir.ui.menu'].with_user(self.manager)._visible_menu_ids()
        self.assertEqual(menu.id in visible, not self.pro)
        self.assertIn(self.env.ref('doorpass.menu_doorpass_scan_log').id, visible)

    def test_upgrade_page_renders(self):
        action = self.env.ref('doorpass.doorpass_pro_upgrade_action')
        result = action.with_user(self.officer).run()
        self.assertEqual(result['res_model'], 'doorpass.pro.upgrade')
        page = self.env['doorpass.pro.upgrade'].browse(result['res_id'])
        self.assertEqual(page.display_name, 'DoorPass Pro')
        arch = self.env['doorpass.pro.upgrade'].get_views([(False, 'form')])['views']['form']['arch']
        self.assertIn(UPGRADE_URL, arch)
        self.assertIn('Unlimited', arch)

    def test_prompts_are_hidden_by_doorpass_is_pro(self):
        for model in ('doorpass.device', 'event.event', 'doorpass.scan.log'):
            arch = self.env[model].get_views([(False, 'form')])['views']['form']['arch']
            self.assertIn(UPGRADE_URL, arch, model)
            self.assertIn('doorpass_is_pro', arch, model)


@tagged('post_install', '-at_install', 'doorpass')
class TestDoorPassEditionHttp(DoorPassEditionMixin, HttpCase):

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls._doorpass_setup()
        cls.pro = cls._pro_installed()

    def test_scanner_footer(self):
        res = self.url_open('/doorpass/scanner')
        self.assertEqual(res.status_code, 200)
        self.assertEqual(UPGRADE_URL in res.text, not self.pro)
        self.assertEqual('class="edition' in res.text, not self.pro)

    def test_pair_limit_message(self):
        if self.Device._doorpass_device_limit() != 1:
            self.skipTest('DoorPass Pro licence active: no device limit')
        main, _raw = self._doorpass_paired_device('Main Gate')
        spare = self.Device.create({'name': 'Spare Phone'})
        main.action_revoke()
        spare.action_generate_pairing_code()
        main.state = 'active'  # the old phone came back before the spare was paired
        res = self.url_open('/doorpass/api/v1/pair', data=json.dumps({'code': spare.pairing_code}),
                            headers={'Content-Type': 'application/json'})
        self.assertEqual(res.status_code, 409)
        body = res.json()
        self.assertEqual(body['error'], 'device_limit')
        self.assertIn('DoorPass', body['message'])
        if not self.pro:
            self.assertIn('DoorPass Pro', body['message'])
