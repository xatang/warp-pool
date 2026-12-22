"""Unit and DRY_RUN integration tests for warp_pool.py."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import warp_pool  # noqa: E402


class TestHelpers(unittest.TestCase):
    def test_env_int(self) -> None:
        with mock.patch.dict(os.environ, {"WP_TEST_INT": "42"}):
            self.assertEqual(warp_pool.env_int("WP_TEST_INT", 7), 42)
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("WP_TEST_INT_MISSING", None)
            self.assertEqual(warp_pool.env_int("WP_TEST_INT_MISSING", 7), 7)

    def test_env_bool(self) -> None:
        for val in ("1", "true", "TRUE", "yes", "on", " 1 "):
            with mock.patch.dict(os.environ, {"WP_TEST_BOOL": val}):
                self.assertTrue(warp_pool.env_bool("WP_TEST_BOOL", False))
        for val in ("0", "false", "no", "off", ""):
            with mock.patch.dict(os.environ, {"WP_TEST_BOOL": val}):
                self.assertFalse(warp_pool.env_bool("WP_TEST_BOOL", True))

    def test_subnet_and_port(self) -> None:
        self.assertEqual(warp_pool._subnet("162.159.192.10:2408"), "162.159.192")
        self.assertEqual(warp_pool._port("162.159.192.10:2408"), "2408")

    def test_migrate_endpoint(self) -> None:
        self.assertIsNone(warp_pool._migrate_endpoint(None))
        self.assertEqual(warp_pool._migrate_endpoint(0), warp_pool.LEGACY_ENDPOINTS[0])
        self.assertEqual(
            warp_pool._migrate_endpoint(len(warp_pool.LEGACY_ENDPOINTS) + 1),
            warp_pool.LEGACY_ENDPOINTS[1],
        )

    def test_dry_should_fail(self) -> None:
        with mock.patch.object(warp_pool, "DRY_FAIL_PLAN", "1:3-5,*:10-12"):
            self.assertFalse(warp_pool.dry_should_fail(1, 2))
            self.assertTrue(warp_pool.dry_should_fail(1, 3))
            self.assertTrue(warp_pool.dry_should_fail(1, 5))
            self.assertFalse(warp_pool.dry_should_fail(2, 4))
            self.assertTrue(warp_pool.dry_should_fail(2, 10))
            self.assertTrue(warp_pool.dry_should_fail(3, 12))
            self.assertFalse(warp_pool.dry_should_fail(3, 13))

    def test_is_engine_account(self) -> None:
        wg_acc = {"private_key": "k"}
        masque_acc = {"private_key": "k", "type": "masque"}
        with mock.patch.object(warp_pool, "ENGINE", "wg"):
            self.assertTrue(warp_pool.is_engine_account(wg_acc))
            self.assertFalse(warp_pool.is_engine_account(masque_acc))
            self.assertFalse(warp_pool.is_engine_account(None))
        with mock.patch.object(warp_pool, "ENGINE", "masque"):
            self.assertFalse(warp_pool.is_engine_account(wg_acc))
            self.assertTrue(warp_pool.is_engine_account(masque_acc))

    def test_masque_eps_and_parse(self) -> None:
        with mock.patch.object(warp_pool, "MASQUE_TRANSPORTS", "h2:443,h3:1.2.3.4:8443"):
            eps = warp_pool._masque_eps()
        self.assertEqual(eps, ["h2:162.159.198.2:443", "h3:1.2.3.4:8443"])
        self.assertEqual(warp_pool.masque_parse(eps[0]), ("h2", "162.159.198.2", "443"))

        with mock.patch.object(warp_pool, "MASQUE_TRANSPORTS", "udp:443"):
            with self.assertRaises(SystemExit):
                warp_pool._masque_eps()

    def test_awg_interface_lines(self) -> None:
        with mock.patch.object(warp_pool, "ENGINE", "wg"):
            self.assertEqual(warp_pool.awg_interface_lines(), "")
        with mock.patch.object(warp_pool, "ENGINE", "awg"):
            lines = warp_pool.awg_interface_lines()
            self.assertIn("Jc =", lines)
            self.assertIn("S1 = 0", lines)
            self.assertIn("H4 = 4", lines)

    def test_xray_snippets_valid_json(self) -> None:
        with mock.patch.object(warp_pool, "TUNNELS", 2), mock.patch.object(warp_pool, "IFACE_PREFIX", "wpool"):
            out = warp_pool.xray_snippets()
        json_lines = [line for line in out.splitlines() if line.startswith("{")]
        self.assertEqual(len(json_lines), 3)  # 2 outbounds + 1 observatory
        parsed = [json.loads(line) for line in json_lines]
        self.assertEqual(parsed[0]["tag"], "wpool1")
        self.assertEqual(parsed[1]["tag"], "wpool2")
        self.assertIn("observatory", parsed[2])


class TestEndpointBook(unittest.TestCase):
    def test_mark_good_and_bad_and_port_ban(self) -> None:
        book = warp_pool.EndpointBook({})
        with mock.patch.object(warp_pool, "ENGINE", "wg"), \
             mock.patch.object(warp_pool, "AUTO_ENDPOINTS", True), \
             mock.patch.object(warp_pool, "BAD_PORT_AFTER", 2), \
             mock.patch.object(warp_pool, "BAD_ENDPOINT_TTL", 3600):
            book.mark_good("162.159.192.1:2408")
            self.assertIn("162.159.192.1:2408", book.good)
            self.assertFalse(book.is_bad("162.159.192.1:2408"))

            book.mark_bad("162.159.192.1:2408")
            self.assertTrue(book.is_bad("162.159.192.1:2408"))
            self.assertFalse(book.port_banned("2408"))

            book.mark_bad("162.159.193.2:2408")
            self.assertTrue(book.port_banned("2408"))
            self.assertTrue(book.is_bad("188.114.96.5:2408"))

    def test_subnet_ban_and_pick_respects_allowed_subnets(self) -> None:
        book = warp_pool.EndpointBook({})
        with mock.patch.object(warp_pool, "ENGINE", "wg"), \
             mock.patch.object(warp_pool, "AUTO_ENDPOINTS", True), \
             mock.patch.object(warp_pool, "BAD_SUBNET_AFTER", 2), \
             mock.patch.object(warp_pool, "BAD_PORT_AFTER", 10), \
             mock.patch.object(warp_pool, "BAD_ENDPOINT_TTL", 3600), \
             mock.patch.object(warp_pool, "AUTO_SUBNETS", ["162.159.195.0/24", "188.114.96.0/24"]):
            book.mark_bad("188.114.96.1:1701")
            self.assertFalse(book.subnet_banned("188.114.96"))
            book.mark_bad("188.114.96.2:908")
            self.assertTrue(book.subnet_banned("188.114.96"))
            self.assertTrue(book.is_bad("188.114.96.99:894"))
            self.assertIn("188.114.96.0/24", book.stats()["banned_subnets"])

            picked = book.pick(busy=set(), avoid_subnets=set(), after=None)
            self.assertTrue(picked.startswith("162.159.195."), msg=f"unexpected pick: {picked}")

    def test_pick_fixed_avoids_busy_and_subnet(self) -> None:
        book = warp_pool.EndpointBook({})
        fixed = ["162.159.192.1:2408", "162.159.192.2:2408", "188.114.96.1:1701"]
        with mock.patch.object(warp_pool, "ENGINE", "wg"), \
             mock.patch.object(warp_pool, "AUTO_ENDPOINTS", False), \
             mock.patch.object(warp_pool, "FIXED_ENDPOINTS", fixed):
            picked = book.pick(
                busy={"162.159.192.1:2408"},
                avoid_subnets={"162.159.192"},
                after="162.159.192.1:2408",
            )
            self.assertEqual(picked, "188.114.96.1:1701")

    def test_pick_masque_rotates_and_skips_banned(self) -> None:
        book = warp_pool.EndpointBook({})
        eps = ["h2:162.159.198.2:443", "h2:162.159.198.2:4443", "h3:162.159.198.1:443"]
        with mock.patch.object(warp_pool, "ENGINE", "masque"), \
             mock.patch.object(warp_pool, "MASQUE_EPS", eps), \
             mock.patch.object(warp_pool, "BAD_ENDPOINT_TTL", 3600):
            book.mark_bad(eps[1])
            picked = book.pick(busy={eps[0]}, avoid_subnets=set(), after=eps[0])
            self.assertEqual(picked, eps[2])


class TestPoolLogic(unittest.TestCase):
    def test_reg_budget_and_routes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            with mock.patch.object(warp_pool, "DATA_DIR", tmp_path), \
                 mock.patch.object(warp_pool, "STATE_PATH", tmp_path / "state.json"), \
                 mock.patch.object(warp_pool, "TUNNELS", 2), \
                 mock.patch.object(warp_pool, "MAX_REG_PER_HOUR", 3), \
                 mock.patch.object(warp_pool, "REG_DIRECT", True), \
                 mock.patch.object(warp_pool, "REG_PROXY", "http://127.0.0.1:10809"), \
                 mock.patch.object(warp_pool, "REG_VIA_TUNNEL", True):
                pool = warp_pool.Pool()
                now = warp_pool.now()
                pool.reg_times.extend([now - 7200, now - 100])
                self.assertEqual(pool.reg_budget_left(), 2)

                pool.tunnels[0].account = {"private_key": "a"}
                pool.tunnels[0].up = True
                pool.tunnels[1].account = {"private_key": "b"}
                pool.tunnels[1].up = True

                routes = pool.reg_routes(exclude=pool.tunnels[0])
                self.assertEqual(routes, ["direct", "proxy", "wpool2"])

    def test_state_save_load_and_corrupt_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            state_path = tmp_path / "state.json"
            with mock.patch.object(warp_pool, "DATA_DIR", tmp_path), \
                 mock.patch.object(warp_pool, "STATE_PATH", state_path), \
                 mock.patch.object(warp_pool, "TUNNELS", 1):
                pool = warp_pool.Pool()
                pool.tunnels[0].endpoint = "162.159.192.1:2408"
                pool.save()
                self.assertTrue(state_path.is_file())

                reloaded = warp_pool.Pool()
                self.assertEqual(reloaded.tunnels[0].endpoint, "162.159.192.1:2408")

                state_path.write_text("{broken json", encoding="utf-8")
                recovered = warp_pool.Pool()
                self.assertIsNone(recovered.tunnels[0].endpoint)

    def test_bootstrap_deduplicates_and_filters_subnets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            state_path = tmp_path / "state.json"
            state_path.write_text(json.dumps({
                "tunnels": {
                    "1": {"account": {"private_key": "k1", "peer_public_key": "p", "v4": "172.16.0.2"},
                          "endpoint": "162.159.195.10:908"},
                    "2": {"account": {"private_key": "k2", "peer_public_key": "p", "v4": "172.16.0.2"},
                          "endpoint": "162.159.195.10:908"},
                    "3": {"account": {"private_key": "k3", "peer_public_key": "p", "v4": "172.16.0.2"},
                          "endpoint": "188.114.96.1:1701"},
                },
                "endpoints": {"good": {"188.114.96.1:1701": warp_pool.now()}, "bad": {}},
            }), encoding="utf-8")
            with mock.patch.object(warp_pool, "DATA_DIR", tmp_path), \
                 mock.patch.object(warp_pool, "STATE_PATH", state_path), \
                 mock.patch.object(warp_pool, "RUN_DIR", tmp_path / "run"), \
                 mock.patch.object(warp_pool, "TUNNELS", 3), \
                 mock.patch.object(warp_pool, "ENGINE", "wg"), \
                 mock.patch.object(warp_pool, "AUTO_ENDPOINTS", True), \
                 mock.patch.object(warp_pool, "AUTO_SUBNETS", ["162.159.195.0/24", "162.159.192.0/24"]), \
                 mock.patch.object(warp_pool, "DRY_RUN", True):
                pool = warp_pool.Pool()
                pool.bootstrap()
                eps = [t.endpoint for t in pool.tunnels]
                self.assertEqual(len(set(eps)), 3)
                self.assertEqual(eps[0], "162.159.195.10:908")
                for ep in eps:
                    self.assertIn(warp_pool._subnet(ep), {"162.159.195", "162.159.192"})

    def test_slow_egress_switches_endpoint_without_rotating_account(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            with mock.patch.object(warp_pool, "DATA_DIR", tmp_path), \
                 mock.patch.object(warp_pool, "STATE_PATH", tmp_path / "state.json"), \
                 mock.patch.object(warp_pool, "TUNNELS", 2), \
                 mock.patch.object(warp_pool, "ENGINE", "wg"), \
                 mock.patch.object(warp_pool, "DRY_RUN", True), \
                 mock.patch.object(warp_pool, "ACTION_COOLDOWN", 0), \
                 mock.patch.object(warp_pool, "EGRESS_FAIL_THRESHOLD", 2), \
                 mock.patch.object(warp_pool, "EGRESS_MAX_MS", 1500):
                pool = warp_pool.Pool()
                for idx, ep in enumerate(("162.159.195.10:908", "188.114.96.1:1701")):
                    t = pool.tunnels[idx]
                    t.account = {"private_key": f"k{idx}", "peer_public_key": "p", "v4": "172.16.0.2"}
                    t.endpoint = ep
                # Simulate tunnel 2 having slow IPv4 egress while tunnel 1 is healthy
                pool.tunnels[0].egress_fails = 0
                pool.tunnels[1].egress_fails = 2
                pool.tunnels[1].egress_ms = 2400
                pool.tick(1)
                self.assertNotEqual(pool.tunnels[1].endpoint, "188.114.96.1:1701")
                self.assertEqual(pool.tunnels[1].rotations, 0)
                self.assertTrue(pool.book.is_bad("188.114.96.1:1701"))

                # If ALL tunnels have slow egress, do not switch endpoints
                ep0, ep1 = pool.tunnels[0].endpoint, pool.tunnels[1].endpoint
                pool.tunnels[0].egress_fails = 2
                pool.tunnels[1].egress_fails = 2
                pool.tick(2)
                self.assertEqual(pool.tunnels[0].endpoint, ep0)
                self.assertEqual(pool.tunnels[1].endpoint, ep1)


class TestDryRunAndCli(unittest.TestCase):
    def _run_cli(self, args: list[str], env_extra: dict[str, str]) -> subprocess.CompletedProcess:
        env = {**os.environ, **env_extra}
        return subprocess.run(
            [sys.executable, str(ROOT / "warp_pool.py"), *args],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_dry_run_healthy_and_rotation_and_all_down(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            run_dir = Path(tmp) / "run"
            env = {
                "DRY_RUN": "1",
                "WARP_TUNNELS": "2",
                "PROBE_INTERVAL": "0",
                "FAIL_THRESHOLD": "2",
                "ENDPOINT_TRIES": "1",
                "ACTION_COOLDOWN": "0",
                "REG_COOLDOWN": "0",
                "MAX_LOOPS": "6",
                "DRY_FAIL_PLAN": "1:1-4,*:5-6",
                "DATA_DIR": str(data_dir),
                "RUN_DIR": str(run_dir),
            }
            res = self._run_cli(["run"], env)
            self.assertEqual(res.returncode, 0, msg=res.stderr)
            self.assertIn("[account_created]", res.stderr)
            self.assertIn("[endpoint_changed]", res.stderr)
            self.assertIn("[account_rotated]", res.stderr)
            self.assertIn("[all_down]", res.stderr)

            status = json.loads((data_dir / "status.json").read_text(encoding="utf-8"))
            self.assertEqual(len(status["tunnels"]), 2)
            state = json.loads((data_dir / "state.json").read_text(encoding="utf-8"))
            self.assertEqual(state["tunnels"]["1"]["rotations"], 1)

    def test_cli_import_wg_and_masque(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            data_dir = Path(tmp) / "data"
            env = {"WARP_TUNNELS": "2", "DATA_DIR": str(data_dir)}

            res_wg = self._run_cli(["import", "1", "PRIVKEY123", "172.16.0.2/32", "2606:4700::1/128"], env)
            self.assertEqual(res_wg.returncode, 0, msg=res_wg.stderr)

            usque_cfg = Path(tmp) / "config.json"
            usque_cfg.write_text(json.dumps({
                "id": "acc-1",
                "access_token": "tok-1",
                "private_key": "EC_PRIV",
                "endpoint_pub_key": "EC_PUB",
                "ipv4": "172.16.0.2",
                "ipv6": "2606:4700::2",
                "endpoint_v4": "162.159.198.1",
            }), encoding="utf-8")
            res_m = self._run_cli(["import", "2", str(usque_cfg)], env)
            self.assertEqual(res_m.returncode, 0, msg=res_m.stderr)

            state = json.loads((data_dir / "state.json").read_text(encoding="utf-8"))
            self.assertEqual(state["tunnels"]["1"]["account"]["private_key"], "PRIVKEY123")
            self.assertEqual(state["tunnels"]["1"]["account"]["v4"], "172.16.0.2")
            self.assertEqual(state["tunnels"]["2"]["account"]["type"], "masque")
            self.assertEqual(state["tunnels"]["2"]["account"]["private_key"], "EC_PRIV")


if __name__ == "__main__":
    unittest.main()
