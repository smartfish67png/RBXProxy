"""main.py - RBXProxy main entry point.

Launches the proxy into its main capture loop: live banner, per-packet action
display, periodic stats, and a graceful stop (Ctrl+C or --duration) that prints
a final summary.

Requires an ADMINISTRATOR console (WinDivert kernel driver):

    python main.py                      # proxy loop using rules.json
    python main.py --duration 60        # auto-stop after 60s
    python main.py --game               # also capture running Roblox game IPs
    python main.py --capture-all        # capture all traffic (debug/wide)
"""

import argparse
import sys

import rbxproxy
import rules
from win_divert import WinDivertError

DESCRIPTION = (
    "RBXProxy main loop: capture Roblox-domain traffic, apply rules.json "
    "(allow/drop/modify), and re-inject everything else untouched."
)


def build_parser():
    p = argparse.ArgumentParser(
        prog="main", description=DESCRIPTION,
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )

    g = p.add_argument_group("capture scope")
    g.add_argument(
        "--domains", action="append", default=None, metavar="FILE",
        help="domain list file (repeatable). Defaults to the ROBLOX_*.txt files.",
    )
    g.add_argument(
        "--game", action="store_true",
        help="also capture direct game-server IPs from running Roblox processes",
    )
    g.add_argument(
        "--game-ip", action="append", default=[], metavar="IP",
        help="add an explicit game-server IP to capture (repeatable)",
    )
    g.add_argument(
        "--all-udp-gameports", action="store_true",
        help="also capture outbound UDP on game ports: 443 (QUIC/HTTP3) and "
             "49152-65535 (game protocol)",
    )
    g.add_argument(
        "--dejitter", type=float, default=0, metavar="MS",
        help="jitter buffer for outbound UDP game traffic: hold packets for "
             "this many milliseconds and release them at a steady rate to "
             "smooth bursts (0 = off). Adds latency equal to MS.",
    )
    g.add_argument(
        "--udp-ports", type=rbxproxy.parse_ports, default=[], metavar="PORTS",
        help="also capture outbound UDP to these destination ports "
             "(comma-separated, e.g. 443 for QUIC/HTTP3)",
    )
    g.add_argument(
        "--all-https", action="store_true",
        help="also relay ALL HTTPS (TCP and UDP port 443, both directions) in "
             "addition to the resolved Roblox IPs. Any image/CDN host - even "
             "IPs that rotate or were never resolved - gets the same "
             "capture/re-inject treatment that keeps Roblox working. This is "
             "the most complete DPI bypass possible without a tunnel or a "
             "MITM certificate. Pair with --quiet to avoid verbose spam.",
    )
    g.add_argument(
        "--adaptive", action="store_true",
        help="adaptive filter: watch the machine's DNS queries (UDP/53) and "
             "auto-learn IPs for any hostname under the Roblox domains, "
             "reopening the capture filter on the fly. CDN IP rotation and "
             "new subdomains are picked up without a restart, so the filter "
             "always covers what the game is actually connecting to.",
    )
    g.add_argument(
        "--dns",
        choices=("system", "doh", "cloudflare", "google", "cleanbrowsing",
                 "opendns", "dot", "auto"),
        default="auto",
        help="how to resolve the domain lists: system DNS, DoH "
             "(doh.opendns.com, cloudflare-dns.com, dns.google, doh.cleanbrowsing.org), "
             "or DoT (208.67.222.222, 1.1.1.1, 8.8.8.8, 185.228.168.9). 'auto' "
             "(default) tries OpenDNS DoH first - returning valid, loadable image CDN edges - "
             "then CleanBrowsing DoH, Cloudflare DoH, Google DoH, and system DNS.",
    )
    g.add_argument(
        "--dns-override", action="store_true", default=True,
        help="active DNS responder: intercept UDP/53 queries for Roblox domains "
             "and synthesize clean DoH responses, eliminating net::ERR_NAME_NOT_RESOLVED "
             "caused by ISP DNS blocking (default: on).",
    )
    g.add_argument(
        "--no-dns-override", action="store_false", dest="dns_override",
        help="disable active DNS response synthesis.",
    )
    g.add_argument(
        "--hosts", action="store_true",
        help="automatically write DoH-resolved Roblox domain entries into "
             "C:\\Windows\\System32\\drivers\\etc\\hosts on start and remove on exit.",
    )
    g.add_argument(
        "--capture-all", action="store_true",
        help="capture ALL outbound/inbound traffic (debug/wide monitor)",
    )
    g.add_argument(
        "--refresh", type=float, default=0, metavar="SEC",
        help="periodically re-resolve domains and reopen the handle",
    )

    g = p.add_argument_group("proxy behavior")
    g.add_argument(
        "--rules", default=rules.DEFAULT_RULES_PATH, metavar="FILE",
        help="JSON rule file",
    )
    g.add_argument("--log", metavar="FILE", help="write JSONL packet log")
    g.add_argument(
        "--summary-sec", type=float, default=3.0, metavar="SEC",
        help="how often to print the aggregate stats line",
    )
    g.add_argument(
        "--duration", type=float, default=0, metavar="SEC",
        help="stop automatically after this many seconds (0 = run until Ctrl+C)",
    )
    g.add_argument(
        "--quiet", action="store_true",
        help="suppress periodic summary lines (per-packet display stays on)",
    )
    return p


SUBCOMMANDS = {"setup", "status", "resolve", "apply-hosts", "remove-hosts", "self-test", "monitor", "proxy"}


def main(argv=None):
    if argv is None:
        argv = sys.argv[1:]
    if argv and argv[0] in SUBCOMMANDS:
        return rbxproxy.main(argv)

    args = build_parser().parse_args(argv)

    rs = rules.RuleSet.load(args.rules)

    if args.hosts:
        import domains
        try:
            count, path = domains.apply_hosts(args.domains, dns=args.dns)
            print(f"  hosts file  : applied {count} DoH host entries to {path}")
        except PermissionError:
            print("warning: elevated console required to write to hosts file", file=sys.stderr)

    print("=" * 64)
    print("  RBXProxy - main loop")
    print("=" * 64)
    print(f"  rules       : {args.rules} ({len(rs.rules)} rule(s), "
          f"default: {rs.default_action})")
    print(f"  capture     : {'ALL traffic' if args.capture_all else 'Roblox domains'}"
          + (" + ALL HTTPS (443)" if args.all_https else "")
          + (" + game IPs" if args.game else ""))
    if args.dejitter:
        print(f"  dejitter    : {args.dejitter:.0f}ms jitter buffer on game UDP")
    if args.adaptive:
        print(f"  adaptive    : DNS learning on (watch UDP/53 for Roblox domains)")
    if args.dns_override:
        print(f"  dns-override: active DNS responder ON (fixes net::ERR_NAME_NOT_RESOLVED)")
    if args.duration:
        print(f"  auto-stop   : after {args.duration:.0f}s")
    print("  stop        : press Ctrl+C (or let --duration expire)")
    print("=" * 64)

    try:
        rbxproxy.run_capture(args, ruleset=rs, verbose=not args.quiet)
    finally:
        if args.hosts:
            import domains
            try:
                domains.remove_hosts()
                print("  hosts file  : cleaned up RBXProxy entries")
            except PermissionError:
                pass


if __name__ == "__main__":
    try:
        main()
    except RuntimeError as exc:
        print(f"error: {exc}", file=sys.stderr)
        sys.exit(1)
    except WinDivertError as exc:
        print(f"windivert error: {exc}", file=sys.stderr)
        sys.exit(1)
