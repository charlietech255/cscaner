import os
import socket
import threading
import time
import unittest
from types import SimpleNamespace
from unittest.mock import patch

from cscan import SUPPORTED_MODULES, build_parser
from modules.ai_analyst import _build_findings_prompt, _ground_truth_summary
from modules.api_emulator import ApiEmulatorServer, scan_api_contract
from modules.web import _cookie_security_flags
from modules.stealth import StealthSession
from modules.ui import print_table, progress_bar
from modules.utils import normalize_target
import modules.crawler as crawler_mod
import modules.active_vuln as active_vuln_mod
from modules.crawler import (
    _BROWSER_HEADERS,
    _UA_CHROME,
    _get,
    curl_impersonation_available,
)


class CliParserTests(unittest.TestCase):
    def test_supported_modules_include_core_workflows(self):
        self.assertIn("dns", SUPPORTED_MODULES)
        self.assertIn("web", SUPPORTED_MODULES)
        self.assertIn("active", SUPPORTED_MODULES)
        self.assertIn("auto", SUPPORTED_MODULES)

    def test_build_parser_accepts_target_and_module(self):
        parser = build_parser()
        args = parser.parse_args([
            "--target",
            "https://example.com",
            "--module",
            "auto",
            "--stealth",
            "--insecure",
            "--credential-testing",
            "--active-max-requests",
            "42",
        ])

        self.assertEqual(args.target, "https://example.com")
        self.assertEqual(args.module, "auto")
        self.assertTrue(args.stealth)
        self.assertTrue(args.insecure)
        self.assertTrue(args.credential_testing)
        self.assertEqual(args.active_max_requests, 42)

    def test_credential_testing_is_disabled_by_default(self):
        args = build_parser().parse_args(["--target", "https://example.com"])
        self.assertFalse(args.credential_testing)

    def test_normalize_target_preserves_https_path_and_query(self):
        self.assertEqual(
            normalize_target("https://charlietech.site/app/search?q=test"),
            "https://charlietech.site/app/search?q=test",
        )
        self.assertEqual(normalize_target("charlietech.site"), "https://charlietech.site")
        with self.assertRaises(ValueError):
            normalize_target("ftp://charlietech.site")

    def test_stealth_configuration_rejects_invalid_values(self):
        with self.assertRaises(ValueError):
            StealthSession(proxy="ftp://proxy.example:21")
        with self.assertRaises(ValueError):
            StealthSession(jitter_min=2, jitter_max=1)

    def test_stealth_headers_do_not_fabricate_network_identity(self):
        session = StealthSession(random_headers=True)
        headers = session._get_headers()
        self.assertNotIn("X-Forwarded-For", headers)
        self.assertNotIn("Referer", headers)

    def test_progress_bar_handles_empty_and_out_of_range_totals(self):
        progress_bar(1, 0)
        progress_bar(-1, 2)
        progress_bar(3, 2)

    def test_print_table_handles_mismatched_row_widths(self):
        print_table(["Name"], [["alpha", "extra"], []])

    def test_build_parser_supports_list_modules(self):
        parser = build_parser()
        args = parser.parse_args(["--list-modules"])
        self.assertTrue(args.list_modules)

    def test_supported_modules_include_nuclei_template_scan(self):
        self.assertIn("nuclei", SUPPORTED_MODULES)

    def test_direct_sqli_scan_requires_authorization_before_requests(self):
        from modules.active_vuln import scan_sqli_target

        result = scan_sqli_target("https://example.com/search?q=test")
        self.assertIn("findings", result)
        self.assertIn("target", result)
        self.assertEqual(result["status"], "authorization_required")

    def test_active_vulnerability_scan_requires_authorization(self):
        result = active_vuln_mod.active_vuln_scan("https://example.com")

        self.assertEqual(result["status"], "authorization_required")
        self.assertEqual(result["scan_status"], "not_started")

    def test_active_scan_budget_caps_requests_and_disables_redirects(self):
        with patch.object(active_vuln_mod.requests, "get") as request:
            request.return_value = SimpleNamespace(status_code=200)

            def send_two_requests():
                active_vuln_mod._run_batch(
                    lambda: active_vuln_mod._get(f"https://example.com/{index}")
                    for index in range(5)
                )
                return {"findings": [{"type": "sample indicator"}]}

            result = active_vuln_mod._run_with_budget(send_two_requests, max_requests=1)

        self.assertEqual(request.call_count, 1)
        self.assertFalse(request.call_args.kwargs["allow_redirects"])
        self.assertEqual(result["scan_status"], "inconclusive")
        self.assertEqual(result["request_stats"]["sent"], 1)
        self.assertTrue(result["request_stats"]["limit_reached"])
        self.assertEqual(result["findings"][0]["confidence"], "suspected")

    def test_direct_sqli_form_cannot_escape_target_origin(self):
        from modules.active_vuln import scan_sqli_target

        result = scan_sqli_target(
            "https://example.com",
            form={"action": "https://outside.example/path", "all_param_names": ["q"]},
            authorized=True,
        )

        self.assertEqual(result["status"], "out_of_scope")
        self.assertEqual(result["findings"], [])

    def test_open_redirect_is_confirmed_only_for_controlled_external_location(self):
        target = "https://target.example/"

        def fake_get(_url, params=None, **_kwargs):
            if params:
                return SimpleNamespace(
                    status_code=302,
                    headers={"Location": "https://evil.com/path"},
                    url=target,
                )
            return SimpleNamespace(status_code=200, headers={}, url=target)

        with patch.object(active_vuln_mod, "_get", side_effect=fake_get):
            findings = active_vuln_mod._test_open_redirect(target, ["next"])

        self.assertEqual(findings[0]["confidence"], "confirmed")
        self.assertIn("baseline host was not available", findings[0]["evidence"])

        def fake_lookalike_get(_url, params=None, **_kwargs):
            location = "https://evil.com.attacker.invalid/path"
            return SimpleNamespace(
                status_code=302 if params else 200,
                headers={"Location": location} if params else {},
                url=target,
            )

        with patch.object(active_vuln_mod, "_get", side_effect=fake_lookalike_get):
            findings = active_vuln_mod._test_open_redirect(target, ["next"])

        self.assertEqual(findings, [])

    def test_requirements_include_camoufox_for_cloudflare_bypass(self):
        requirements_path = __file__.rsplit("/tests", 1)[0] + "/requirements.txt"
        with open(requirements_path, "r", encoding="utf-8") as fh:
            text = fh.read()
        self.assertIn("camoufox[geoip]", text)

    def test_ground_truth_summary_contains_only_observed_evidence(self):
        results = {
            "dns": {"ipv4": ["93.184.216.34"], "mx": ["mail.example.com"]},
            "ports_common": [{"port": 443, "state": "open", "banner": "Apache 2.4.41"}],
            "ssl": {"subject": {"commonName": "example.com"}, "issuer": {"organizationName": "Example CA"}},
            "web_vuln": {"exposed": [("/admin", 403, "forbidden")]},
        }

        summary = _ground_truth_summary(results)
        self.assertIn("93.184.216.34", summary)
        self.assertIn("443/tcp", summary)
        self.assertIn("/admin", summary)
        self.assertIn("ONLY VERIFIED FINDINGS", summary)
        self.assertNotIn("CVE-", summary)

    def test_ground_truth_summary_handles_empty_results(self):
        summary = _ground_truth_summary({})
        self.assertIn("No verified findings", summary)

    def test_ai_findings_prompt_handles_port_result_shapes(self):
        prompt = _build_findings_prompt("https://example.com", {
            "ports_common": [
                {"port": 443, "state": "open", "banner": "nginx"},
                (8080, "HTTP service", "extra metadata"),
            ],
            "ssh": {"vulnerable": True, "credential": ("alice", "secret")},
        })
        self.assertIn("443/tcp", prompt)
        self.assertIn("8080/tcp", prompt)
        self.assertNotIn("alice:secret", prompt)

    def test_cookie_security_flags_parse_raw_set_cookie_headers(self):
        raw_headers = SimpleNamespace(getlist=lambda name: [
            "session=abc; Secure; HttpOnly; SameSite=Lax",
            "tracking=xyz",
        ])
        response = SimpleNamespace(raw=SimpleNamespace(headers=raw_headers), headers={})

        cookies = _cookie_security_flags(response)

        self.assertEqual(cookies, [
            {"name": "session", "secure": True, "httponly": True, "samesite": "Lax"},
            {"name": "tracking", "secure": False, "httponly": False, "samesite": None},
        ])

    def test_api_emulator_contract_works_on_live_local_server(self):
        server = ApiEmulatorServer(("127.0.0.1", 0), state_file="/tmp/cscan_api_emulator_test_state.json")
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        deadline = time.time() + 5
        while time.time() < deadline:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(0.2)
                try:
                    sock.connect(("127.0.0.1", port))
                    break
                except OSError:
                    time.sleep(0.1)
        else:
            server.shutdown()
            server.server_close()
            self.fail("live emulator server did not start in time")

        try:
            result = scan_api_contract(
                f"http://127.0.0.1:{port}",
                username="alice",
                password="secret",
            )
            self.assertTrue(result["token_issued"])
            self.assertTrue(result["contract_ok"])
            self.assertTrue(any(item["route"] == "/api/v1/users" for item in result["findings"]))
        finally:
            server.shutdown()
            server.server_close()
            try:
                import os
                os.remove("/tmp/cscan_api_emulator_test_state.json")
            except FileNotFoundError:
                pass

    def test_api_emulator_lists_all_routes(self):
        server = ApiEmulatorServer(("127.0.0.1", 0), state_file="/tmp/cscan_api_emulator_routes_state.json")
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        deadline = time.time() + 5
        while time.time() < deadline:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(0.2)
                try:
                    sock.connect(("127.0.0.1", port))
                    break
                except OSError:
                    time.sleep(0.1)
        else:
            server.shutdown()
            server.server_close()
            self.fail("live emulator server did not start in time")

        try:
            result = scan_api_contract(
                f"http://127.0.0.1:{port}",
                username="alice",
                password="secret",
            )
            self.assertIn("routes", result)
            self.assertTrue(any(route.get("path") == "/api/v1/endpoints" for route in result["routes"]))
        finally:
            server.shutdown()
            server.server_close()
            try:
                os.remove("/tmp/cscan_api_emulator_routes_state.json")
            except FileNotFoundError:
                pass

    def test_termux_mobile_api_enum_returns_candidate_endpoints(self):
        from modules.mobile_api_enum import enumerate_mobile_api_endpoints

        result = enumerate_mobile_api_endpoints(
            "https://example.com",
            wordlist=["/api", "/api/v1", "/health"],
            probe=False,
        )
        self.assertIn("target", result)
        self.assertIn("endpoints", result)
        self.assertTrue(any(item["path"] == "/api" for item in result["endpoints"]))

    def test_auto_scan_pipeline_gates_sqli_step_on_authorization(self):
        from cscan import _build_auto_scan_steps

        steps = _build_auto_scan_steps("https://example.com", 10, False, None, None, False)
        labels = [label for label, _, _ in steps]
        self.assertTrue(any("API Enumeration" in label for label in labels))
        self.assertFalse(any("SQLi Smoke" in label for label in labels))

        authorized_steps = _build_auto_scan_steps(
            "https://example.com", 10, False, None, None, False,
            active_testing_authorized=True,
        )
        authorized_labels = [label for label, _, _ in authorized_steps]
        self.assertTrue(any("SQLi Smoke" in label for label in authorized_labels))

    def test_active_scan_summary_avoids_overclaiming_results(self):
        from cscan import _active_vuln_summary

        level, message = _active_vuln_summary({
            "total": 0,
            "scan_status": "inconclusive",
        })
        self.assertEqual(level, "warn")
        self.assertIn("inconclusive", message)

        level, message = _active_vuln_summary({
            "total": 1,
            "scan_status": "partial",
        })
        self.assertEqual(level, "alert")
        self.assertIn("candidate", message)
        self.assertIn("0 confirmed, 1 candidate", message)

        level, message = _active_vuln_summary({
            "total": 2,
            "findings": [
                {"confidence": "confirmed"},
                {"confidence": "suspected"},
            ],
            "scan_status": "complete",
        })
        self.assertEqual(level, "alert")
        self.assertIn("1 confirmed, 1 candidate", message)

    def test_scan_api_contract_accepts_hosted_url_and_token(self):
        result = scan_api_contract(
            "http://127.0.0.1:8081",
            username="alice",
            password="secret",
        )
        self.assertIn("base_url", result)
        self.assertIn("findings", result)


class OriginIPDiscoveryTests(unittest.TestCase):
    """Tests for the osint_origin_ip module."""

    def test_origin_candidate_dedupe_merges_sources(self):
        from modules.osint_origin_ip import OriginCandidate, OriginIPReport

        report = OriginIPReport(domain="example.com")
        report.add(OriginCandidate(ip="1.2.3.4", source="mx:mail", evidence="lead A", confidence="possible"))
        report.add(OriginCandidate(ip="1.2.3.4", source="cert_sh:old", evidence="lead B", confidence="confirmed",
                                   verified_response_snippet="<html>real</html>"))
        self.assertEqual(len(report.candidates), 1)
        self.assertEqual(report.candidates[0].confidence, "confirmed")
        self.assertIn("mx:mail", report.candidates[0].source)
        self.assertIn("cert_sh:old", report.candidates[0].source)

    def test_is_cloudflare_ip_matches_published_ranges(self):
        from modules.osint_origin_ip import _is_cloudflare_ip

        self.assertTrue(_is_cloudflare_ip("104.16.5.5"))
        self.assertTrue(_is_cloudflare_ip("172.67.214.70"))
        self.assertTrue(_is_cloudflare_ip("131.0.72.3"))
        self.assertFalse(_is_cloudflare_ip("203.0.113.5"))
        self.assertFalse(_is_cloudflare_ip("8.8.8.8"))

    def test_find_origin_ip_returns_report_shape(self):
        from modules.osint_origin_ip import find_origin_ip

        report = find_origin_ip("https://mruhakika.site", verify=False)
        self.assertIsNotNone(report.cf_ips)
        self.assertIsInstance(report.candidates, list)

    def test_crtsh_query_returns_candidates_or_empty_list(self):
        from modules.osint_origin_ip import _query_crtsh

        results = _query_crtsh("example.com")
        self.assertIsInstance(results, list)


class SubdomainFinderTests(unittest.TestCase):
    """Tests for the dedicated deep subdomain finder module (offline parsers)."""

    def test_parse_crtsh_json_filters_apex_and_wildcards(self):
        from modules.subdomain_finder import _parse_crtsh

        data = [
            {"name_value": "api.example.com\n*.api.example.com"},
            {"name_value": "example.com"},
            {"name_value": " mail.example.com\n*."},
        ]
        names = _parse_crtsh(data, "example.com")
        self.assertIn("api.example.com", names)
        self.assertIn("mail.example.com", names)
        self.assertNotIn("example.com", names)
        self.assertNotIn("*.api.example.com", names)

    def test_parse_rapiddns_html_extracts_subdomains(self):
        from modules.subdomain_finder import _parse_rapiddns

        html = (
            '<a href="//api.example.com">api.example.com</a> '
            '<td>mail.example.com</td> '
            '<td>example.com</td> unrelated'
        )
        names = _parse_rapiddns(html, "example.com")
        self.assertIn("api.example.com", names)
        self.assertIn("mail.example.com", names)
        self.assertNotIn("example.com", names)

    def test_parse_hackertarget_csv(self):
        from modules.subdomain_finder import _parse_hackertarget

        text = (
            "api.example.com,1.2.3.4\n"
            "mail.example.com,5.6.7.8\n"
            "bad.example.com,not-an-ip\n"
            "example.com,9.9.9.9\n"
        )
        names, ips = _parse_hackertarget(text, "example.com")
        self.assertIn("api.example.com", names)
        self.assertIn("mail.example.com", names)
        self.assertNotIn("bad.example.com", names)
        self.assertNotIn("example.com", names)
        self.assertEqual(ips.get("api.example.com"), "1.2.3.4")

    def test_parse_otx_json(self):
        from modules.subdomain_finder import _parse_otx

        data = {
            "passive_dns": [
                {"hostname": "admin.example.com."},
                {"hostname": "example.com"},
                {"hostname": ""},
            ]
        }
        names = _parse_otx(data, "example.com")
        self.assertIn("admin.example.com", names)
        self.assertNotIn("example.com", names)

    def test_extract_hostname_strips_scheme_and_path(self):
        from modules.subdomain_finder import extract_hostname

        self.assertEqual(extract_hostname("https://example.com/admin?q=1"), "example.com")
        self.assertEqual(extract_hostname("example.com"), "example.com")


class EmailFinderTests(unittest.TestCase):
    def test_extract_emails_from_text(self):
        from modules.email_finder import _extract_from_text

        text = ("mailto:support@example.com and admin@example.com "
                "then support@example.com again, guest@example.com."
                " info@example.net should be kept too.")
        found = _extract_from_text(text, "example.com")
        self.assertIn("support@example.com", found)
        self.assertIn("admin@example.com", found)
        self.assertIn("guest@example.com", found)
        self.assertEqual(len(found), 4)

    def test_extract_ignores_placeholder_domains(self):
        from modules.email_finder import _extract_from_text

        text = ("Contact user@example.com never user@example.test "
                "or user@p.example.invalid or user@example.local.")
        found = _extract_from_text(text, "example.com")
        self.assertIn("user@example.com", found)
        self.assertNotIn("user@example.test", found)
        self.assertEqual(len(found), 1)

    def test_role_and_external_classification(self):
        from modules.email_finder import _is_role, _is_external

        self.assertTrue(_is_role("info@example.com"))
        self.assertTrue(_is_role("admin@example.com"))
        self.assertFalse(_is_role("jdoe@example.com"))
        self.assertFalse(_is_external("jdoe@example.com", "example.com"))
        self.assertFalse(_is_external("jdoe@sub.example.com", "example.com"))
        self.assertFalse(_is_external("jdoe@sub.example.com", "sub.example.com"))
        self.assertTrue(_is_external("jdoe@external.net", "example.com"))

    def test_register_dedupes_across_sources(self):
        from modules.email_finder import _extract_from_text

        a = _extract_from_text("support@example.com", "example.com")
        b = _extract_from_text("Support@example.com", "example.com")
        self.assertEqual(a, b)


class CrawlerFingerprintTests(unittest.TestCase):
    def test_browser_headers_include_chrome_tells(self):
        self.assertEqual(_BROWSER_HEADERS["User-Agent"], _UA_CHROME)
        for key in ("sec-ch-ua", "sec-ch-ua-mobile", "Sec-Fetch-Dest",
                    "Sec-Fetch-Mode", "Sec-Fetch-Site", "Upgrade-Insecure-Requests"):
            self.assertIn(key, _BROWSER_HEADERS)
        self.assertNotIn("ohc-cralwer", _BROWSER_HEADERS)
        self.assertNotIn("scanner", _BROWSER_HEADERS["User-Agent"].lower())

    def test_curl_impersonation_detection_is_stable(self):
        result = curl_impersonation_available()
        self.assertIsInstance(result, bool)

    def test_get_reports_connection_error_message(self):
        resp = _get("http://127.0.0.1:1", timeout=1)
        self.assertIsNone(resp)
        err = crawler_mod._last_http_error or ""
        self.assertIn("127.0.0.1", err)
        self.assertTrue(
            any(k in err for k in ("ConnectTimeout", "Max retries exceeded", "ConnectionError")),
            err,
        )

    def test_get_passes_extra_headers_through(self):
        resp = _get("https://example.com", timeout=15, headers={"Foo": "Bar"})
        self.assertIsNotNone(resp)


class ResponsiveUiAndReportTests(unittest.TestCase):
    def test_progress_line_clamps_to_narrow_termux_width(self):
        from modules.ui import _format_progress_line, vis_len

        with patch("modules.ui.shutil.get_terminal_size", return_value=os.terminal_size((46, 24))):
            for cur, tot, lbl in [
                (1, 100, "d1 /very/long/path/to/some/endpoint/page.php"),
                (68, 100, "SQLi /search.php?q=1&sort=asc&page=2"),
                (100, 100, "crawling complete"),
                (5, 0, "indeterminate radar sweep"),
            ]:
                line = _format_progress_line(cur, tot, lbl, frame=cur, elapsed=12.3)
                self.assertNotIn("\n", line)
                self.assertLessEqual(vis_len(line), 45, f"Line overflowed 45 cols: {line!r}")

    def test_live_progress_updates_and_exits_cleanly(self):
        from modules.ui import LiveProgress

        with LiveProgress(total=10, label="checking") as prog:
            prog.update(current=5, label="halfway")
            prog.update(current=10, label="done")
            prog.finish("Completed 10 checks")
        self.assertIsNone(prog._thread)

    def test_responsive_banner_menu_and_table_fit_mobile_width(self):
        import io
        from contextlib import redirect_stdout
        from modules.ui import _build_banner, _build_menu, kv_card, print_table, section, vis_len

        with patch("modules.ui.shutil.get_terminal_size", return_value=os.terminal_size((46, 24))):
            for rendered in (_build_banner(), _build_menu()):
                for line in rendered.splitlines():
                    self.assertLessEqual(vis_len(line), 46, f"Overflow at 46 cols: {line!r}")

            buf = io.StringIO()
            with redirect_stdout(buf):
                section("WEB CRAWLER & ATTACK SURFACE DISCOVERY")
                kv_card("ATTACK SURFACE", [("Pages", "95"), ("Unique Forms", "5 (392×)")], compact_pairs=True)
                print_table(
                    ["Subdomain", "IP", "Status", "Source"],
                    [["very-long-subdomain-name.example.com", "203.0.113.42", "OPEN", "crt.sh + bruteforce"]],
                )
            for line in buf.getvalue().splitlines():
                self.assertLessEqual(vis_len(line), 46, f"Component overflowed 46 cols: {line!r}")

    def test_crawler_deduplicates_identical_forms_with_counts(self):
        crawler = crawler_mod.WebCrawler("https://example.com", max_depth=1, max_pages=10)
        crawler.forms = [
            {"method": "GET", "action": "https://example.com/search.php", "all_param_names": ["q"]},
            {"method": "GET", "action": "https://example.com/search.php?q=test", "all_param_names": ["q"]},
            {"method": "POST", "action": "https://example.com/login.php", "all_param_names": ["username", "password"]},
            {"method": "GET", "action": "https://example.com/cart.php?add=1", "all_param_names": ["qty", "set"]},
            {"method": "GET", "action": "https://example.com/cart.php?add=10", "all_param_names": ["qty", "set", "coupon"]},
        ]
        deduped = crawler._deduplicated_forms()
        self.assertEqual(len(deduped), 3)
        self.assertEqual(deduped[0]["path"], "/search.php")
        self.assertEqual(deduped[0]["count"], 2)
        self.assertEqual(deduped[1]["path"], "/login.php")
        self.assertEqual(deduped[1]["count"], 1)
        self.assertEqual(deduped[2]["path"], "/cart.php")
        self.assertEqual(deduped[2]["count"], 2)
        self.assertEqual(deduped[2]["params"], ["coupon", "qty", "set"])

    def test_report_builder_renders_clean_txt_and_xss_safe_html(self):
        from modules.report_builder import extract_report_metrics, render_html_report, render_txt_report

        sample = {
            "active_vuln": {
                "findings": [
                    {
                        "type": "Reflected XSS",
                        "severity": "HIGH",
                        "confidence": "confirmed",
                        "param": "q",
                        "method": "GET",
                        "url": "https://example.com/search.php",
                        "payload": "<script>alert(1)</script>",
                        "evidence": "Unescaped payload reflected in HTML body",
                    }
                ],
                "total": 1,
            },
            "crawl": {"pages_crawled": 42, "forms": []},
        }
        metrics = extract_report_metrics(sample)
        self.assertEqual(metrics["risk_level"], "HIGH")
        self.assertEqual(metrics["counts"]["HIGH"], 1)
        self.assertEqual(metrics["pages_crawled"], 42)

        txt = render_txt_report("https://example.com", sample, ip="93.184.216.34")
        self.assertIn("HIGHLIGHTED FINDINGS (1)", txt)
        self.assertIn("Reflected XSS", txt)
        self.assertNotIn("{'type':", txt)

        html = render_html_report("https://example.com", sample, ip="93.184.216.34")
        self.assertIn("<!DOCTYPE html>", html)
        self.assertIn("Reflected XSS", html)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;alert(1)&lt;/script&gt;", html)


class SeniorEngineeringUpgradeTests(unittest.TestCase):
    def test_build_parser_supports_pipeline_and_concurrency_flags(self):
        args = build_parser().parse_args([
            "-l", "scope.txt",
            "--stdin",
            "--jsonl",
            "-o", "out.html",
            "--concurrency", "12",
            "-y",
            "-m", "crawl",
        ])
        self.assertEqual(args.targets_file, "scope.txt")
        self.assertTrue(args.stdin)
        self.assertTrue(args.jsonl)
        self.assertEqual(args.output, "out.html")
        self.assertEqual(args.concurrency, 12)
        self.assertTrue(args.yes)
        self.assertEqual(args.module, "crawl")

    def test_load_targets_deduplicates_and_skips_comments(self):
        import io
        import tempfile
        from cscan import load_targets

        with tempfile.NamedTemporaryFile("w", delete=False, encoding="utf-8") as tmp:
            tmp.write("# scope file\n\nhttps://a.example\n b.example \n")
            tmp_path = tmp.name

        try:
            stdin_buf = io.StringIO("https://a.example\nc.example\n# comment\n")
            targets = load_targets(
                target="a.example",
                targets_file=tmp_path,
                stdin_stream=stdin_buf,
            )
            self.assertEqual(
                targets,
                ["https://a.example", "https://b.example", "https://c.example"],
            )
        finally:
            os.unlink(tmp_path)

    def test_concurrent_crawler_respects_max_pages_and_collects_results(self):
        pages = {
            "https://crawl.example": '<a href="/p1?id=1">1</a><a href="/p2?q=a">2</a><a href="/p3">3</a>',
            "https://crawl.example/p1?id=1": '<form action="/login" method="POST"><input name="user"></form><a href="/p4">4</a>',
            "https://crawl.example/p2?q=a": '<a href="/p5">5</a>',
            "https://crawl.example/p3": '<p>three</p>',
            "https://crawl.example/p4": '<p>four</p>',
            "https://crawl.example/p5": '<p>five</p>',
        }

        def fake_get(url, **_kwargs):
            if url.endswith("robots.txt") or "cscan_probe_" in url:
                return SimpleNamespace(status_code=404, text="", content=b"", headers={}, cookies={})
            html = pages.get(url, "<p>ok</p>")
            return SimpleNamespace(
                status_code=200,
                text=html,
                content=html.encode(),
                headers={"Content-Type": "text/html", "Server": "nginx"},
                cookies={},
            )

        with patch.object(crawler_mod, "_get", side_effect=fake_get):
            crawler = crawler_mod.WebCrawler(
                "https://crawl.example",
                max_depth=2,
                max_pages=4,
                workers=4,
                respect_robots=False,
            )
            result = crawler.crawl()

        self.assertLessEqual(len(crawler.visited), 4)
        self.assertGreaterEqual(result["pages_crawled"], 1)
        self.assertIn("Server: nginx", result["technologies"])

    def test_ssrf_suppresses_baseline_and_echoed_false_positives(self):
        def fake_echo_get(url, params=None, **_kwargs):
            if not params:
                return SimpleNamespace(status_code=200, text="Welcome to localhost portal", url=url)
            val = next(iter(params.values()))
            return SimpleNamespace(
                status_code=200,
                text=f"Welcome to localhost portal; invalid target: {val}",
                url=url,
            )

        with patch.object(active_vuln_mod, "_get", side_effect=fake_echo_get):
            self.assertEqual(active_vuln_mod._test_ssrf("https://target.example/", ["url"]), [])

        def fake_meta_get(url, params=None, **_kwargs):
            if not params:
                return SimpleNamespace(status_code=200, text="OK", url=url)
            val = next(iter(params.values()))
            if "169.254.169.254" in val:
                return SimpleNamespace(status_code=200, text="ami-id: ami-0abcdef1234567890", url=url)
            return SimpleNamespace(status_code=200, text="OK", url=url)

        with patch.object(active_vuln_mod, "_get", side_effect=fake_meta_get):
            hits = active_vuln_mod._test_ssrf("https://target.example/", ["url"])
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["confidence"], "confirmed")
            self.assertEqual(hits[0]["severity"], "CRITICAL")

    def test_sqli_boolean_blind_suppresses_reflected_dynamic_noise(self):
        # Dynamic page with 20-byte nonce variance and reflected parameter — NOT vulnerable
        counter = {"n": 0}

        def fake_dynamic_get(url, params=None, **_kwargs):
            counter["n"] += 1
            val = next(iter((params or {}).values()), "")
            nonce = "x" * (10 if counter["n"] % 2 else 30)
            return SimpleNamespace(
                status_code=200,
                text=f"<html>{nonce} Search results for: {val}</html>",
                url=url,
            )

        with patch.object(active_vuln_mod, "_get", side_effect=fake_dynamic_get):
            with patch.object(active_vuln_mod, "_run_batch", return_value=None):
                hits = active_vuln_mod._test_sqli("https://target.example/search", ["q"])
                self.assertEqual(hits, [])

        # Genuine boolean divergence: 1=1 matches baseline, 1=2 omits result block (>120B shorter)
        def fake_vuln_get(url, params=None, **_kwargs):
            val = next(iter((params or {}).values()), "")
            if "1=2" in val:
                return SimpleNamespace(status_code=200, text="<html>No items found.</html>", url=url)
            return SimpleNamespace(
                status_code=200,
                text="<html>" + ("Item details row. " * 12) + "</html>",
                url=url,
            )

        with patch.object(active_vuln_mod, "_get", side_effect=fake_vuln_get):
            with patch.object(active_vuln_mod, "_run_batch", return_value=None):
                hits = active_vuln_mod._test_sqli("https://target.example/item", ["id"])
                self.assertTrue(any(h["type"] == "SQL Injection (Boolean Blind)" for h in hits))
                self.assertEqual(hits[0]["confidence"], "confirmed")


class ApiEmulatorAndPathEnumTests(unittest.TestCase):
    def test_build_parser_supports_api_module(self):
        self.assertIn("api", SUPPORTED_MODULES)
        args = build_parser().parse_args(["-t", "https://example.com", "-m", "api"])
        self.assertEqual(args.module, "api")

    def test_api_emulator_scan_reports_failure_when_unreachable(self):
        result = scan_api_contract(
            "http://127.0.0.1:1",
            username="alice",
            password="secret",
        )
        self.assertFalse(result["contract_ok"])
        self.assertTrue(any(item.get("status") == 0 for item in result["findings"]))

    def test_api_emulator_handles_invalid_ids_and_options(self):
        import urllib.error
        import urllib.request

        state_path = "/tmp/cscan_api_emulator_err_test.json"
        server = ApiEmulatorServer(("127.0.0.1", 0), state_file=state_path)
        port = server.server_port
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()

        try:
            login_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/auth/login",
                data=b'{"username":"alice","password":"secret"}',
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(login_req, timeout=5) as resp:
                import json
                token = json.loads(resp.read().decode("utf-8"))["token"]

            bad_id_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/v1/users/notanint",
                headers={"Authorization": f"Bearer {token}"},
                method="GET",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx1:
                urllib.request.urlopen(bad_id_req, timeout=5)
            self.assertEqual(ctx1.exception.code, 400)

            bad_page_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/v1/users?page=abc",
                headers={"Authorization": f"Bearer {token}"},
                method="GET",
            )
            with self.assertRaises(urllib.error.HTTPError) as ctx2:
                urllib.request.urlopen(bad_page_req, timeout=5)
            self.assertEqual(ctx2.exception.code, 400)

            opt_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/health",
                method="OPTIONS",
            )
            with urllib.request.urlopen(opt_req, timeout=5) as opt_resp:
                self.assertEqual(opt_resp.status, 204)
                self.assertIn("OPTIONS", opt_resp.headers.get("Allow", ""))
        finally:
            server.shutdown()
            server.server_close()
            try:
                os.remove(state_path)
            except FileNotFoundError:
                pass

    def test_path_api_enum_origin_normalization_and_soft404_fix(self):
        import modules.path_api_enum as path_enum_mod

        body_150 = '{"error":"missing"}' + (" " * 130)
        api_body_150 = '{"status":"ok","items":[]}' + (" " * 124)

        def fake_request(_method, url, **_kwargs):
            if url.endswith("/api/v1"):
                return SimpleNamespace(
                    status_code=200,
                    text=api_body_150,
                    content=api_body_150.encode(),
                    headers={"Content-Type": "application/json"},
                )
            return SimpleNamespace(
                status_code=404,
                text=body_150,
                content=body_150.encode(),
                headers={"Content-Type": "application/json"},
            )

        with patch.object(path_enum_mod, "_request", side_effect=fake_request):
            enum = path_enum_mod.APIEnumerator(
                "https://example.com/search.php?q=1",
                wordlist=["/api/v1", "/missing"],
                workers=2,
            )
            self.assertEqual(enum.base_url, "https://example.com")
            res = enum.enumerate()
            self.assertEqual(res["endpoints_found"], 1)
            self.assertEqual(res["endpoints"][0]["path"], "/api/v1")

        with patch.object(path_enum_mod, "_request", return_value=None):
            enum_down = path_enum_mod.APIEnumerator(
                "https://unreachable.invalid",
                wordlist=["/api/v1"],
                workers=2,
            )
            res_down = enum_down.enumerate()
            self.assertEqual(res_down["paths_checked"], 0)
            self.assertEqual(res_down["endpoints_found"], 0)


if __name__ == "__main__":
    unittest.main()
