{
    'name': 'DoorPass Event Check-in & QR Ticketing',
    'summary': 'Offline-first QR ticketing, QR scanner, e-ticket, offline check-in, event badge scanner, ticket validation & mobile attendee check-in app for Odoo Events.',
    'description': """
DoorPass Event Check-in & QR Ticketing
======================================

DoorPass turns Odoo Events into a complete QR ticketing and event check-in
system. Every event registration gets a cryptographically signed QR code
ticket (a digital event pass / e-ticket), and your door staff validate
attendees with a fast mobile scanner app that keeps working offline.

Built for conferences, festivals, concerts, expos, trade shows, workshops,
seminars, meetups, galas and corporate events of any size.

QR ticketing and digital passes
-------------------------------
* Registration QR code for every attendee, ready to print on an event badge
  or attendee badge, or to show on a phone as a digital pass.
* Signed QR passes (anti-fraud): tickets cannot be forged or edited.
* Works with standard Odoo Events event registration.

Event check-in and scanner app
------------------------------
* QR code check-in (event checkin) for attendee check-in, guest check-in and
  visitor check-in.
* Ticket scanner / QR scanner / badge scanner as a mobile scanner PWA:
  a PWA scanner, camera scanner and web scanner that runs in any phone browser.
* Staff scanner devices registered and managed from Odoo.

Offline-first check-in
----------------------
* Offline check-in with no-internet check-in at the door.
* Background sync uploads scans as soon as the connection returns.

Ticket validation and entry verification
----------------------------------------
* Ticket validation, attendee verification, pass verification and entry
  verification in a single scan.
* Duplicate scan detection blocks reused or shared tickets.

Event entry management and attendance tracking
----------------------------------------------
* Event entry management, door control, gate check-in and admission
  control for crowd check-in and venue check-in.
* Real-time attendance tracking per event.
* Check-in log and scan audit log of every scan, device and result.
""",
    'version': '19.0.1.0.3',
    'category': 'Marketing/Events',
    'author': 'Zafir Sk Heerah',
    'maintainer': 'Zafir Sk Heerah',
    'website': 'https://github.com/zfir-dev/doorpass',
    'support': 'izafirsk@gmail.com',
    'license': 'LGPL-3',
    'depends': ['event', 'mail'],
    'data': [
        'security/ir.model.access.csv',
        'views/doorpass_pro_upgrade_views.xml',
        'views/doorpass_device_views.xml',
        'views/doorpass_scan_log_views.xml',
        'views/event_event_views.xml',
        'views/event_registration_views.xml',
        'views/doorpass_templates.xml',
        'views/doorpass_menus.xml',
    ],
    'images': ['static/description/banner.png'],
    'post_init_hook': 'post_init_hook',
    'application': False,
    'installable': True,
}
