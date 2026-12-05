"""NetTS main window (Flet >= 1.0).

Layout: header on the top left, tab bar on the top right; each tab has a compact control area at the
top and a results area that fills (and scrolls within) the remaining height.
"""
import asyncio
import socket
import time
from collections import deque
from datetime import datetime

import flet as ft
import pandas as pd

from .. import CREDIT, __version__, checks, config, netinfo, proc, report
from .. import envs as envmod
from .. import diagnostics as dx
from .. import intel
from ..compat import flet_warning
from ..log import drain_notes, log, setup
from ..runner import TESTS, iter_tests, normalize_host, plan
from ..storage import append_csv
from .components import Counter, ResultPanel, df_to_table, progress, text_field

UNITS = {"bps": 1, "Kbps": 1e3, "Mbps": 1e6, "Gbps": 1e9}
ADAPTER_COLS = ["Adapter", "Description", "Physical Address", "IPv4 Address", "Default Gateway", "DNS Servers"]
DEFAULT_TESTS = {"lookup", "ping", "traceroute", "tcp"}
PAGE_PADDING = 16
HEADER_WIDTH = 200
TABS_MAX_WIDTH = 780
BUTTON_HEIGHT = 56  # same height as a TextField, so rows line up
MONITOR_SAMPLES = 60
MONITOR_BAR_MAX = 48


def tab_content(*controls, scroll: bool = False) -> ft.Container:
    """Padded, height-filling container for the content of one tab."""
    return ft.Container(
        ft.Column(list(controls), spacing=10, expand=True, scroll=ft.ScrollMode.AUTO if scroll else None),
        padding=ft.Padding.only(top=12), expand=True)


def kv_row(icon, label: str, value: ft.Control) -> ft.Row:
    """Icon + bold label + value. Plain rows (not ListTiles) so nothing is clipped."""
    return ft.Row([ft.Icon(icon, size=20), ft.Text(label, weight=ft.FontWeight.BOLD, width=150), value],
                  vertical_alignment=ft.CrossAxisAlignment.CENTER, spacing=10)


def card(*controls) -> ft.Card:
    return ft.Card(ft.Container(ft.Column(list(controls), spacing=12), padding=16))


def main(page: ft.Page):
    setup(config.LOG_DIR)
    page.title = f"NetTS {__version__} - Network Troubleshooter"
    page.window.width, page.window.height = 1100, 760
    page.window.min_width, page.window.min_height = 960, 560
    page.padding = PAGE_PADDING
    store = report.ReportStore()
    if warning := flet_warning():
        log.warning(warning)  # shown as a note on the System tab
    ENVS = envmod.available()  # under WSL: [WSL distro, Windows host]
    multi = len(ENVS) > 1
    if problem := envmod.interop_problem():
        log.warning(problem)
    env_boxes = {e.key: ft.Checkbox(label=e.label, value=True) for e in ENVS}

    def current_envs() -> list:
        """Environments ticked under "Run on" (all of them when there is only one)."""
        return [e for e in ENVS if env_boxes[e.key].value]

    def notify(msg: str, color: str = "green") -> None:
        page.show_dialog(ft.SnackBar(ft.Text(msg, color=color), show_close_icon=True))

    async def run_task(bar, panel: ResultPanel, fn, *args, cancel_btn=None, labels=None) -> None:
        """Run blocking work in a thread. `fn` returns a dict {title: data} or an iterator of
        (title, data) pairs, which are shown as they arrive. Warnings are shown as notes."""
        proc.CANCEL.clear()
        drain_notes()
        bar.visible = True
        if cancel_btn:
            cancel_btn.visible = True
        panel.clear()
        page.update()
        try:
            out = await asyncio.to_thread(fn, *args)
            if isinstance(out, dict):
                panel.add_all(out)
            else:
                done, i = object(), 0
                while True:
                    if labels and i < len(labels):
                        panel.set_status(f"Running {labels[i]}...")
                        page.update()
                    item = await asyncio.to_thread(next, out, done)
                    if item is done:
                        break
                    panel.add(*item)
                    i += 1
                    page.update()
        except ValueError as err:
            notify(str(err), "red")
        except Exception:  # noqa: BLE001 - never leave the UI stuck on a progress bar
            log.exception("Task failed")
            notify("Something went wrong. Details are in netts.log.", "red")
        finally:
            panel.set_status("")
            if proc.CANCEL.is_set():
                panel.add("Cancelled", "Stopped before all tests finished.")
            if notes := drain_notes():
                panel.add("Notes", "\n".join(f"• {n}" for n in notes))
            bar.visible = False
            if cancel_btn:
                cancel_btn.visible = False
            page.update()

    # ---- System ------------------------------------------------------
    # Adapter details can take seconds (PowerShell via WSL interop), so they are loaded after the first paint.
    adapter_box = ft.Column([ft.Text("Loading network adapters...", italic=True)], spacing=10)
    public_ip_text = ft.Text("not checked yet", selectable=True, expand=True)

    async def detect_public_ip(e):
        if config.is_offline():
            public_ip_text.value = "disabled in offline mode"
            return page.update()
        public_ip_text.value = "checking..."
        page.update()
        ip = await asyncio.to_thread(intel.public_ip)
        if ip:
            info = await asyncio.to_thread(intel.ip_info, ip)
            public_ip_text.value = f"{ip}  ({info['isp'] or 'unknown ISP'}, {info['country'] or '?'})"
        else:
            public_ip_text.value = "could not be determined (offline?)"
        page.update()

    offline_badge = ft.Text("OFFLINE MODE", size=11, weight=ft.FontWeight.BOLD, color=ft.Colors.ORANGE,
                            visible=config.is_offline())

    def on_offline_change(e) -> None:
        config.set_offline(e.control.value)
        offline_badge.visible = config.is_offline()
        page.update()
        notify("Offline mode on: third-party services are not contacted." if config.is_offline()
               else "Offline mode off: some checks contact public services (see About).",
               "green" if config.is_offline() else "orange")

    offline_switch = ft.Switch(label="Offline mode: never contact third-party services",
                               value=config.is_offline(), on_change=on_offline_change)
    info_rows = [
        kv_row(ft.Icons.LAPTOP_OUTLINED, "Hostname", ft.Text(socket.gethostname(), selectable=True)),
        kv_row(ft.Icons.PUBLIC, "Public IP", ft.Row(
            [public_ip_text, ft.OutlinedButton(content="Detect", on_click=detect_public_ip)],
            expand=True, vertical_alignment=ft.CrossAxisAlignment.CENTER)),
        kv_row(ft.Icons.SHIELD_OUTLINED, "Privacy", offline_switch)]

    async def load_system() -> None:
        """Fill in the adapter tables (runs in a thread, after the window is already visible)."""
        _, adapters = await asyncio.to_thread(dx.system_info)
        win_adapters = await asyncio.to_thread(netinfo.windows_host_adapters)  # non-empty under WSL only
        store.add("System", "Network adapters", adapters)
        sections = [
            ft.Text("Network adapters" + (" (WSL / Linux side)" if netinfo.IS_WSL else ""),
                    weight=ft.FontWeight.BOLD, size=15),
            ft.Row([df_to_table(adapters, ADAPTER_COLS)], scroll=ft.ScrollMode.AUTO)
            if not adapters.empty else ft.Text("Adapter details are not available on this system.")]
        if not win_adapters.empty:
            sections += [ft.Text("Network adapters (Windows host)", weight=ft.FontWeight.BOLD, size=15),
                         ft.Row([df_to_table(win_adapters, ADAPTER_COLS)], scroll=ft.ScrollMode.AUTO)]
        if notes := drain_notes():
            sections.append(ft.Text("\n".join(f"• {n}" for n in notes), size=12))
        adapter_box.controls = sections
        page.update()

    system_tab = tab_content(card(*info_rows), adapter_box, scroll=True)

    # ---- Quick diagnosis ---------------------------------------------
    pb_diag, pb_diag_holder = progress()
    diag_panel = ResultPanel(store, "Diagnose")

    def diagnosis_stream(envs: list):
        for env in envs:
            df = env.quick_diagnosis()
            prefix = f"{env.label}: " if len(envs) > 1 else ""
            yield f"{prefix}Conclusion", df.iloc[-1]["Detail"]
            yield f"{prefix}Checks", df.iloc[:-1]

    async def run_diag(e):
        envs = current_envs()
        if not envs:
            return notify("Select at least one environment under 'Run on'.", "red")
        await run_task(pb_diag, diag_panel, diagnosis_stream, envs,
                       labels=[f"quick diagnosis on {env.label}" for env in envs for _ in (0, 1)])

    diagnose_tab = tab_content(
        ft.Text("Checks the adapter, gateway, internet, DNS and HTTPS in order, and tells you where the "
                "problem is."),
        ft.OutlinedButton(content="Run quick diagnosis", icon=ft.Icons.HEALTH_AND_SAFETY, height=44,
                          on_click=run_diag),
        pb_diag_holder, diag_panel.view)

    # ---- Speed test --------------------------------------------------
    pb_speed, pb_speed_holder = progress()
    unit = ft.Dropdown(label="Unit", value="Mbps", width=150, dense=True,
                       options=[ft.DropdownOption(key=u, text=u) for u in UNITS])
    speed_status = ft.Text("Ready. Results are also saved to speed.csv.", size=13)
    speed_state = {"last": {}, "history": []}  # last result per environment key; history of all runs

    def metric_card(icon, title: str):
        value = ft.Text("-", size=38, weight=ft.FontWeight.BOLD)
        unit_text = ft.Text("", size=14)
        bar = ft.ProgressBar(value=0, bar_height=8, border_radius=4)
        note = ft.Text("", size=12)
        body = ft.Column([
            ft.Row([ft.Icon(icon, size=20), ft.Text(title, weight=ft.FontWeight.BOLD)], spacing=8),
            ft.Row([value, unit_text], vertical_alignment=ft.CrossAxisAlignment.END, spacing=6),
            bar, note], spacing=8)
        return ft.Card(ft.Container(body, padding=16), expand=True), (value, unit_text, bar, note)

    speed_rows = {}  # env key -> {"row": Row, "dl": widgets, "ul": widgets, "lat": widgets}
    for env in ENVS:
        suffix = f"  ({env.label})" if multi else ""
        dl_card, dl_w = metric_card(ft.Icons.DOWNLOAD, "Download" + suffix)
        ul_card, ul_w = metric_card(ft.Icons.UPLOAD, "Upload" + suffix)
        lat_card, lat_w = metric_card(ft.Icons.TIMER_OUTLINED, "Latency" + suffix)
        speed_rows[env.key] = {"row": ft.Row([dl_card, ul_card, lat_card], spacing=12),
                               "dl": dl_w, "ul": ul_w, "lat": lat_w}
    details_view = ft.Column([ft.Text("No tests run yet.")])
    history_view = ft.Column([ft.Text("No tests run yet.")])

    def latency_label(ms: float) -> str:
        return "Excellent" if ms < 20 else "Good" if ms < 50 else "Fair" if ms < 100 else "Poor"

    def render_speed() -> None:
        """Redraw all speed widgets from the stored results in the selected unit."""
        div, u = UNITS[unit.value], unit.value
        hist = speed_state["history"]
        best = max((max(h["download_bps"], h["upload_bps"]) for h in hist), default=1) or 1
        detail_rows = []
        for env in ENVS:
            r = speed_state["last"].get(env.key)
            if not r:
                continue
            w = speed_rows[env.key]
            for (val, unit_t, bar, note), bps in ((w["dl"], r["download_bps"]), (w["ul"], r["upload_bps"])):
                val.value, unit_t.value = f"{bps / div:,.1f}", u
                bar.value = min(1.0, bps / best)
                note.value = f"{bps / 1e6:,.1f} Mbps"
            val, unit_t, bar, note = w["lat"]
            val.value, unit_t.value = f"{r['ping_ms']:.0f}", "ms"
            bar.value = max(0.02, 1 - r["ping_ms"] / 200)
            note.value = latency_label(r["ping_ms"])
            detail_rows.append({"Environment": env.label, "Server": r["server"], "Your ISP": r["isp"] or "-",
                                "Public IP": r["ip"] or "-", "Method": r["method"]})
        if detail_rows:
            details_view.controls = [df_to_table(pd.DataFrame(detail_rows))]
        if hist:
            df = pd.DataFrame([{
                "Time": h["time"], "Environment": h["env"], f"Download ({u})": f"{h['download_bps'] / div:,.2f}",
                f"Upload ({u})": f"{h['upload_bps'] / div:,.2f}", "Latency (ms)": f"{h['ping_ms']:.0f}",
                "Server": h["server"]} for h in hist])
            history_view.controls = [df_to_table(df)]

    def on_unit_change(e) -> None:
        render_speed()
        page.update()

    unit.on_select = on_unit_change

    async def run_speed(e):
        envs = current_envs()
        if not envs:
            return notify("Select at least one environment under 'Run on'.", "red")
        start_btn.disabled = True
        pb_speed.visible = True
        failed = []
        for env in envs:  # one after the other: the tests would compete for the same bandwidth
            speed_status.value = f"{env.label}: starting..." if multi else "Starting..."
            page.update()
            phase = {"text": "starting..."}
            task = asyncio.create_task(asyncio.to_thread(env.speed_test, lambda t, p=phase: p.update(text=t)))
            while not task.done():  # show the phase the worker thread is in
                text = f"{env.label}: {phase['text']}" if multi else phase["text"].capitalize()
                if speed_status.value != text:
                    speed_status.value = text
                    page.update()
                await asyncio.sleep(0.3)
            result = task.result()
            if result is None:
                failed.append(env.label)
                continue
            result.update(time=datetime.now().strftime("%H:%M:%S"), env=env.label)
            speed_state["last"][env.key] = result
            speed_state["history"].insert(0, result)
            row = pd.DataFrame([{
                "download_mbps": round(result["download_bps"] / 1e6, 2),
                "upload_mbps": round(result["upload_bps"] / 1e6, 2), "latency_ms": result["ping_ms"],
                "server": result["server"], "isp": result["isp"], "ip": result["ip"], "method": result["method"]}])
            append_csv(row, "speed.csv", environment=env.label)
            store.add("Speed", f"Speed test ({env.label})" if multi else "Speed test", row)
            render_speed()
        pb_speed.visible = False
        start_btn.disabled = False
        if failed:
            speed_status.value = ("Disabled in offline mode." if config.is_offline()
                                  else f"Speed test failed on: {', '.join(failed)}. Are you online?")
            page.update()
            return notify(speed_status.value, "red")
        speed_status.value = "Done."
        page.update()
        notify("Speed test completed")

    start_btn = ft.FilledButton(content="Start speed test", icon=ft.Icons.PLAY_ARROW, height=44,
                                on_click=run_speed)
    speed_tab = tab_content(
        *[speed_rows[e.key]["row"] for e in ENVS],
        ft.Row([start_btn, unit, speed_status], spacing=16, vertical_alignment=ft.CrossAxisAlignment.CENTER),
        pb_speed_holder,
        ft.Text("Test details", weight=ft.FontWeight.BOLD, size=15),
        ft.Row([details_view], scroll=ft.ScrollMode.AUTO),
        ft.Text("History (this session)", weight=ft.FontWeight.BOLD, size=15),
        ft.Row([history_view], scroll=ft.ScrollMode.AUTO),
        scroll=True)

    # ---- Host tests --------------------------------------------------
    pb_host, pb_host_holder = progress()
    host_panel = ResultPanel(store, "Host tests")
    addr = text_field("Host name or IP address", "For example example.com, 8.8.8.8 or a full URL", expand=True)
    port = Counter()
    boxes = {key: ft.Checkbox(label=t.title, value=key in DEFAULT_TESTS) for key, t in TESTS.items()}
    # fixed-width cells give a tidy 4-column grid (setting width on Checkbox itself scales it)
    box_list = [ft.Container(cb, width=190) for cb in boxes.values()]
    check_grid = ft.Column([ft.Row(box_list[i:i + 4], spacing=8) for i in range(0, len(box_list), 4)], spacing=0)
    save_log = ft.Checkbox(label="Save results to CSV", value=True)
    options_btn = ft.TextButton(content="Hide options", icon=ft.Icons.EXPAND_LESS)
    cancel_btn = ft.OutlinedButton(content="Cancel", icon=ft.Icons.STOP, height=44, visible=False)

    def set_options_visible(visible: bool) -> None:
        check_grid.visible = visible
        options_btn.content = "Hide options" if visible else "Show options"
        options_btn.icon = ft.Icons.EXPAND_LESS if visible else ft.Icons.EXPAND_MORE

    def toggle_options(e) -> None:
        set_options_visible(not check_grid.visible)
        page.update()

    options_btn.on_click = toggle_options
    cancel_btn.on_click = lambda e: proc.CANCEL.set()

    async def run_host(e):
        try:
            host = normalize_host(addr.value)
        except ValueError as err:
            return notify(str(err), "red")
        chosen = [k for k, cb in boxes.items() if cb.value]
        if not chosen:
            return notify("Select at least one test.", "red")
        envs = current_envs()
        if not envs:
            return notify("Select at least one environment under 'Run on'.", "red")
        set_options_visible(False)  # give the results the space
        await run_task(pb_host, host_panel, iter_tests, host, port.value, chosen, save_log.value, envs,
                       cancel_btn=cancel_btn,
                       labels=[f"{TESTS[k].title} on {env.label}" if multi else TESTS[k].title
                               for env, k in plan(chosen, envs)])

    host_tab = tab_content(
        ft.Row([addr, port.row], vertical_alignment=ft.CrossAxisAlignment.START),
        check_grid,  # 4 per row; collapses after a run so results get the space
        ft.Row([ft.OutlinedButton(content="Run tests", icon=ft.Icons.PLAY_ARROW, height=44, on_click=run_host),
                cancel_btn, save_log, options_btn], spacing=20),
        pb_host_holder, host_panel.view)

    # ---- DNS ---------------------------------------------------------
    pb_dns, dns_holder = progress()
    dns_panel = ResultPanel(store, "DNS")
    domain = text_field("Domain", "For example example.com", expand=True)
    subdomain = text_field("Sub-domain", "Optional, e.g. www", width=220)

    def dns_checks(name: str, sub: str, envs: list):
        name = normalize_host(name)
        full = f"{sub}.{name}" if sub else name
        for env in envs:
            prefix = f"{env.label}: " if len(envs) > 1 else ""
            compare, records = env.dns_compare(full), env.dns_lookup(name, sub)
            append_csv(compare, "dns_compare.csv", target=name, environment=env.label)
            append_csv(records, "dns.csv", target=name, environment=env.label)
            yield f"{prefix}Resolver comparison", compare
            yield f"{prefix}DNS records", records

    async def run_dns(e):
        envs = current_envs()
        if not envs:
            return notify("Select at least one environment under 'Run on'.", "red")
        await run_task(pb_dns, dns_panel, dns_checks, domain.value, subdomain.value.strip(), envs,
                       labels=[f"DNS checks on {env.label}" for env in envs for _ in (0, 1)])

    dns_tab = tab_content(
        ft.Row([domain, subdomain], vertical_alignment=ft.CrossAxisAlignment.START),
        ft.OutlinedButton(content="Check DNS", icon=ft.Icons.SEARCH, height=44, on_click=run_dns),
        dns_holder, dns_panel.view)

    # ---- Network (Ethernet / Wi-Fi / Routing / Firewall / Checks) ----
    pb_net, pb_net_holder = progress()
    net_panel = ResultPanel(store, "Network")
    NET_VIEWS = {
        "eth": ("Ethernet", ft.Icons.CABLE, netinfo.ethernet_report,
                "Link state, speed, duplex and error counters. Low speed or errors usually mean a bad cable."),
        "wifi": ("Wi-Fi", ft.Icons.WIFI, netinfo.wifi_report,
                 "Current connection, signal, nearby networks and channel crowding."),
        "route": ("Routing", ft.Icons.ALT_ROUTE, netinfo.routing_report,
                  "Routing table and ARP / neighbour table: where traffic goes and who answers."),
        "fw": ("Firewall", ft.Icons.SHIELD_OUTLINED, netinfo.firewall_report,
               "Firewall status, listening ports and which outgoing ports are allowed. "
               "Some details need root / administrator rights."),
        "checks": ("Checks", ft.Icons.FACT_CHECK_OUTLINED, checks.lan_checks_all,
                   "Clock (NTP), captive portal, proxy, VPN, IPv6 and DHCP lease."),
    }
    net_hint = ft.Text(NET_VIEWS["eth"][3] + (
        "  WSL detected: Windows host data is read through PowerShell." if netinfo.IS_WSL else ""), size=13)

    async def run_net(e=None):
        key = net_view.selected[0] if net_view.selected else "eth"
        net_hint.value = NET_VIEWS[key][3]
        await run_task(pb_net, net_panel, NET_VIEWS[key][2])

    net_view = ft.SegmentedButton(
        selected=["eth"], allow_empty_selection=False, allow_multiple_selection=False,
        segments=[ft.Segment(value=k, label=ft.Text(v[0]), icon=v[1]) for k, v in NET_VIEWS.items()],
        on_change=run_net)
    network_tab = tab_content(
        ft.Row([net_view, ft.OutlinedButton(content="Refresh", icon=ft.Icons.REFRESH, height=40, on_click=run_net)],
               spacing=16, vertical_alignment=ft.CrossAxisAlignment.CENTER),
        net_hint, pb_net_holder, net_panel.view)

    # ---- Monitor (continuous ping) -----------------------------------
    mon = {"running": False, "targets": []}
    mon_cards = ft.Column(spacing=8, scroll=ft.ScrollMode.AUTO, expand=True)
    mon_status = ft.Text("Pings each target once a second and draws the last minute. "
                         "Tall red bars are lost packets.", size=13)
    mon_extra = text_field("Extra host (optional)", "Checked together with the targets below", width=300)

    def bar_color(ms) -> str:
        if ms is None:
            return ft.Colors.RED
        return ft.Colors.GREEN if ms < 50 else ft.Colors.ORANGE if ms < 150 else ft.Colors.DEEP_ORANGE

    def make_target(name: str, host: str, env) -> dict:
        bars = [ft.Container(width=8, height=2, bgcolor=ft.Colors.OUTLINE_VARIANT, border_radius=2)
                for _ in range(MONITOR_SAMPLES)]
        stats = ft.Text("waiting for the first reply...", size=13)
        mon_cards.controls.append(ft.Card(ft.Container(ft.Column([
            ft.Row([ft.Text(f"{env.label}: {name}" if multi else name, weight=ft.FontWeight.BOLD),
                    ft.Text(host, size=12)], spacing=10),
            ft.Row(bars, spacing=2, vertical_alignment=ft.CrossAxisAlignment.END, height=MONITOR_BAR_MAX + 4),
            stats], spacing=6), padding=14)))
        return {"name": name, "host": host, "env": env, "bars": bars, "stats": stats,
                "samples": deque(maxlen=MONITOR_SAMPLES), "sent": 0, "lost": 0}

    def render_target(t: dict) -> None:
        s = list(t["samples"])
        ok = [x for x in s if x is not None]
        for i, bar in enumerate(t["bars"]):  # newest sample at the right edge
            idx = i - (MONITOR_SAMPLES - len(s))
            if idx < 0:
                bar.height, bar.bgcolor = 2, ft.Colors.OUTLINE_VARIANT
            else:
                v = s[idx]
                bar.bgcolor = bar_color(v)
                bar.height = MONITOR_BAR_MAX if v is None else 4 + min(1.0, v / 200) * (MONITOR_BAR_MAX - 4)
        last = s[-1] if s else None
        loss = 100 * t["lost"] / t["sent"] if t["sent"] else 0
        t["stats"].value = (
            ("Last: no reply" if last is None else f"Last {last:.0f} ms")
            + (f"   Avg {sum(ok) / len(ok):.0f}   Min {min(ok):.0f}   Max {max(ok):.0f} ms" if ok else "")
            + f"   Loss {loss:.1f}% ({t['lost']}/{t['sent']})")

    def monitor_summary() -> pd.DataFrame:
        rows = []
        for t in mon["targets"]:
            ok = [x for x in t["samples"] if x is not None]
            rows.append({"Environment": t["env"].label, "Target": t["name"], "Host": t["host"],
                         "Sent": t["sent"], "Lost": t["lost"],
                         "Loss (%)": round(100 * t["lost"] / t["sent"], 1) if t["sent"] else 0,
                         "Avg (ms)": round(sum(ok) / len(ok), 1) if ok else None,
                         "Min (ms)": min(ok) if ok else None, "Max (ms)": max(ok) if ok else None})
        return pd.DataFrame(rows)

    async def toggle_monitor(e):
        if mon["running"]:
            mon["running"] = False
            return
        extra = mon_extra.value.strip()
        if extra:
            try:
                extra = dx.validate_host(extra)
            except ValueError as err:
                return notify(str(err), "red")
        envs = current_envs()
        if not envs:
            return notify("Select at least one environment under 'Run on'.", "red")
        mon_btn.content, mon_btn.icon = "Stop", ft.Icons.STOP
        mon_status.value = "Starting..."
        mon_cards.controls.clear()
        page.update()
        targets = []  # (name, host, env)
        for env in envs:
            _, ad = await asyncio.to_thread(env.system_info)
            if gw := dx.default_gateway(ad):
                targets.append(("Default gateway", gw, env))
            if not config.is_offline():
                targets += [("Cloudflare DNS", "1.1.1.1", env), ("Google DNS", "8.8.8.8", env)]
            if extra:
                targets.append(("Extra host", extra, env))
        if not targets:
            mon_btn.content, mon_btn.icon = "Start monitoring", ft.Icons.PLAY_ARROW
            page.update()
            return notify("Offline mode: enter an extra host (or have a default gateway) to monitor.", "red")
        mon["targets"] = [make_target(n, h, env) for n, h, env in targets]
        mon["running"] = True
        mon_status.value = "Running. Press Stop to finish and add a summary to the report."
        try:
            while mon["running"]:
                t0 = time.monotonic()
                results = await asyncio.gather(*[
                    asyncio.to_thread(t["env"].ping_once, t["host"], 1, False) for t in mon["targets"]])
                for t, rtt in zip(mon["targets"], results):
                    t["samples"].append(rtt)
                    t["sent"] += 1
                    t["lost"] += rtt is None
                    render_target(t)
                page.update()
                await asyncio.sleep(max(0.0, 1.0 - (time.monotonic() - t0)))
        except Exception:  # noqa: BLE001 - e.g. the browser tab was closed
            log.info("Monitor loop ended", exc_info=True)
        finally:
            mon["running"] = False
            mon_btn.content, mon_btn.icon = "Start monitoring", ft.Icons.PLAY_ARROW
            if mon["targets"] and any(t["sent"] for t in mon["targets"]):
                store.add("Monitor", "Monitor summary", monitor_summary())
                mon_status.value = "Stopped. A summary was added to the report."
            try:
                page.update()
            except Exception:  # noqa: BLE001
                pass

    mon_btn = ft.FilledButton(content="Start monitoring", icon=ft.Icons.PLAY_ARROW, height=44,
                              on_click=toggle_monitor)
    monitor_tab = tab_content(
        ft.Row([mon_btn, mon_extra], spacing=16, vertical_alignment=ft.CrossAxisAlignment.START),
        mon_status, mon_cards)

    # ---- Header (left) + tab bar (right) -----------------------------
    tabs = [
        ("System", ft.Icons.INFO_OUTLINED, system_tab),
        ("Diagnose", ft.Icons.HEALTH_AND_SAFETY_OUTLINED, diagnose_tab),
        ("Speed", ft.Icons.SPEED_OUTLINED, speed_tab),
        ("Host tests", ft.Icons.TROUBLESHOOT_OUTLINED, host_tab),
        ("DNS", ft.Icons.DNS_OUTLINED, dns_tab),
        ("Network", ft.Icons.LAN_OUTLINED, network_tab),
        ("Monitor", getattr(ft.Icons, "MONITOR_HEART_OUTLINED", ft.Icons.SHOW_CHART), monitor_tab),
    ]

    async def export_report(e):
        if store.empty:
            return notify("Nothing to export yet. Run a test first.", "red")
        try:
            path = await asyncio.to_thread(report.save, store)
        except OSError as err:
            return notify(f"Could not write the report: {err}", "red")
        notify(f"Report saved: {path}")

    def show_about(e) -> None:
        page.show_dialog(ft.AlertDialog(
            title=ft.Text(f"NetTS {__version__}"),
            content=ft.Column([
                ft.Text(CREDIT),
                ft.Text("Free software under the MIT licence: you may use, copy, modify and distribute it, "
                        "provided the copyright notice and licence text are kept (credit the author).", size=13),
                ft.Text("Privacy: NetTS has no telemetry and keeps results on this computer. Some checks contact "
                        "public services and send them the host or IP you are testing: Team Cymru (ASN), rdap.org "
                        "(WHOIS), OpenDNS / ipify (public IP), Cloudflare, Google, Quad9 and speedtest.net "
                        "(speed, DNS, reachability), portquiz.net (outbound ports), pool.ntp.org (clock), "
                        "gstatic.com (captive portal). Turn on Offline mode (System tab) to disable all of them.",
                        size=12),
                ft.Text("Built with Flet, pandas, psutil, requests, dnspython and speedtest-cli.", size=12),
                ft.Text(f"Logs and reports: {config.LOG_DIR}", size=12, selectable=True)],
                tight=True, spacing=10, width=520),
            actions=[ft.TextButton("Close", on_click=lambda _: page.pop_dialog())]))

    header = ft.Container(
        ft.Column([
            ft.Row([ft.Text("NetTS", size=24, weight=ft.FontWeight.BOLD),
                    ft.IconButton(ft.Icons.DESCRIPTION_OUTLINED, tooltip="Export report (HTML)",
                                  on_click=export_report),
                    ft.IconButton(ft.Icons.INFO_OUTLINE, tooltip="About NetTS", on_click=show_about)],
                   spacing=4, vertical_alignment=ft.CrossAxisAlignment.CENTER),
            ft.Row([ft.Text("Network troubleshooter", size=12), offline_badge], spacing=6)], spacing=0),
        width=HEADER_WIDTH)
    tab_holder = ft.Container(
        ft.TabBar(tabs=[ft.Tab(label=ft.Row([ft.Icon(icon, size=18), ft.Text(label)], spacing=6, tight=True),
                               height=44) for label, icon, _ in tabs],
                  scrollable=True, tab_alignment=ft.TabAlignment.START),
        width=TABS_MAX_WIDTH)

    def fit_tab_bar(e=None) -> None:
        """Keep the tab bar on the right, shrinking it (it then scrolls) in narrow windows."""
        available = (page.width or 1100) - 2 * PAGE_PADDING - HEADER_WIDTH
        tab_holder.width = max(240, min(TABS_MAX_WIDTH, available))
        if e is not None:
            page.update()

    page.on_resize = fit_tab_bar
    fit_tab_bar()
    net_loaded = {"done": False}

    async def on_tab_change(e) -> None:
        """Load the Network view the first time its tab is opened."""
        if tabs[e.control.selected_index][0] == "Network" and not net_loaded["done"]:
            net_loaded["done"] = True
            await run_net()

    page.add(ft.Tabs(
        length=len(tabs), expand=True, on_change=on_tab_change,
        content=ft.Column([
            ft.Row([header, tab_holder], alignment=ft.MainAxisAlignment.SPACE_BETWEEN,
                   vertical_alignment=ft.CrossAxisAlignment.CENTER),
            ft.Row([ft.Text("Run on:", weight=ft.FontWeight.BOLD), *env_boxes.values(),
                    ft.Text("Applies to Diagnose, Speed, Host tests, DNS and Monitor. System and Network "
                            "always show every environment.", size=12)],
                   spacing=14, visible=multi, vertical_alignment=ft.CrossAxisAlignment.CENTER),
            ft.TabBarView(controls=[content for *_, content in tabs], expand=True)], expand=True)))
    page.run_task(load_system)  # after page.add: the window appears first, the tables follow
