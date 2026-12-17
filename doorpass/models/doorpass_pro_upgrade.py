from odoo import api, fields, models


class DoorpassProUpgrade(models.TransientModel):
    """Backs the Lite vs Pro comparison page under Events > DoorPass > DoorPass Pro."""
    _name = 'doorpass.pro.upgrade'
    _inherit = ['doorpass.edition.mixin']
    _description = 'DoorPass Pro Upgrade'

    name = fields.Char(default='DoorPass Pro', readonly=True)

    @api.model
    def action_open_upgrade(self):
        page = self.create({})
        return {
            'type': 'ir.actions.act_window',
            'name': page.name,
            'res_model': self._name,
            'res_id': page.id,
            'view_mode': 'form',
            'views': [(False, 'form')],
            'target': 'current',
        }
