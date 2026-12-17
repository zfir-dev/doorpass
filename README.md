# DoorPass Event Check-in

Offline-first QR check-in for **Odoo Events** (Odoo 18.0 and 19.0). Free, LGPL-3.

Website: https://doorpass.zfir.dev

DoorPass turns any phone into a gate scanner. Attendee QR codes are signed with HMAC-SHA256, the scanner app downloads the tickets and checks them on the device, and scans sync back to Odoo when the connection returns.

## Features

- Signed, tamper-proof QR tickets (per-event secret, HMAC-SHA256)
- Offline-first scanner app (installable PWA) at `/doorpass/scanner`: camera scanning, manual code and attendee name search, green / yellow / red feedback, IndexedDB ticket cache and scan queue, automatic sync
- Attendee pass page at `/doorpass/ticket/<token>` with a scannable QR code
- Single-entry check-in; manual check-in and undo from the registration form
- Idempotent offline delta sync (`client_event_id`), earliest scan wins
- One paired scanner device: short-lived pairing codes, hashed device tokens, revocation
- Check-In Log and live counters on the event form

## DoorPass Pro

DoorPass Pro installs next to this free Lite addon and keeps your events, devices and scans. It adds:

- Unlimited active scanner devices, per-gate device scoping and multi-gate sync
- Re-entry, multi-entry, daily and time window check-in policies, with per ticket type overrides
- Gate analytics (graph and pivot) and one-click CSV scan export
- Apple Wallet (`.pkpass`) and Google Wallet pass export for attendee tickets

See https://doorpass.zfir.dev for details.

## Branches

| Odoo | Branch |
| --- | --- |
| 19.0 | [`19.0`](../../tree/19.0) |
| 18.0 | [`18.0`](../../tree/18.0) |

The addon lives in `doorpass/` at the repository root.

## Install

1. Copy `doorpass/` into your addons path (or add this repository to it).
2. Update the apps list and install **DoorPass Event Check-in** (depends on `event`).
3. In *Events → DoorPass → Paired Devices*, create a device and generate a pairing code.
4. Open `/doorpass/scanner` on a phone, scan the pairing code and start checking attendees in.

## Device API

All routes are under `/doorpass/api/v1` and use `Authorization: Bearer <device token>`:

| Method | Route | Purpose |
| --- | --- | --- |
| POST | `/pair` | Exchange a pairing code for a device token |
| GET | `/events` | Events the device may scan |
| GET | `/events/<id>/snapshot` | Signed tickets, policy and verification key for offline scanning |
| POST | `/sync` | Upload offline scans and get registration changes since a cursor |
| GET | `/events/<id>/stats` | Live check-in counters |

## Tests

```
odoo -d test_db -i doorpass --test-enable --test-tags /doorpass --stop-after-init
```

## Support

izafirsk@gmail.com

## License

LGPL-3. See [LICENSE](LICENSE).
