from odoo import api, fields, models

UPGRADE_URL = 'https://doorpass.zfir.dev'


class DoorpassEditionMixin(models.AbstractModel):
    """Tells views and the scanner whether DoorPass Pro is installed, so Lite can hide its upgrade prompts."""
    _name = 'doorpass.edition.mixin'
    _description = 'DoorPass Edition'

    doorpass_is_pro = fields.Boolean('DoorPass Pro Installed', compute='_compute_doorpass_is_pro')

    def _compute_doorpass_is_pro(self):
        is_pro = self._doorpass_is_pro()
        for record in self:
            record.doorpass_is_pro = is_pro

    @api.model
    def _doorpass_is_pro(self):
        """True once the doorpass_pro add-on is installed. DoorPass Pro may override this."""
        return bool(self.env['ir.module.module'].sudo().search_count([
            ('name', '=', 'doorpass_pro'),
            ('state', 'in', ('installed', 'to upgrade')),
        ]))

    @api.model
    def _doorpass_upgrade_url(self):
        return UPGRADE_URL
