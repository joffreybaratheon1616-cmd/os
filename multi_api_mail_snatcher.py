#!/usr/bin/env python3
"""
DISABLED SECURITY PLACEHOLDER: Multi-proxy mailbox harvesting and OTP forwarding.

This legacy standalone utility attempted to take over or harvest a mailbox and
extract/forward authentication codes. It is intentionally non-operational.
The file remains in place so existing deployment references fail safely with
a clear message rather than silently disappearing.

For legitimate mail integrations, use an explicitly authorized mailbox and
provider-supported OAuth/API access; never collect or forward third-party
authentication codes.
"""


def main() -> int:
    print("DISABLED: this legacy mailbox-harvesting utility has been deactivated. ")
    print("No network requests or credential access were performed.")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
