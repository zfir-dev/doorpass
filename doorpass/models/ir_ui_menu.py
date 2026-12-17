from odoo import models


class IrUiMenu(models.Model):
    _inherit = 'ir.ui.menu'

    def _visible_menu_ids(self, debug=False):
        """Hide the DoorPass Pro upgrade menu once DoorPass Pro is installed."""
        visible = super()._visible_menu_ids(debug=debug)
        menu = self.env.ref('doorpass.menu_doorpass_pro_upgrade', raise_if_not_found=False)
        if menu and menu.id in visible and self.env['doorpass.edition.mixin']._doorpass_is_pro():
            visible = type(visible)(menu_id for menu_id in visible if menu_id != menu.id)
        return visible
