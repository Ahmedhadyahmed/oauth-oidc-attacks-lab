import json
import os
import subprocess
import sys
import unittest


ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG_QUERY = (
    "import config, json; "
    "from client_app.app import app as client_app; "
    "print(json.dumps({"
    "'mode': config.MODE, "
    "'client_url': config.CLIENT_URL, "
    "'public_host': config.PUBLIC_HOST, "
    "'client_port': config.CLIENT_PORT, "
    "'routes': config.ROUTES, "
    "'callback': config.REGISTERED_REDIRECT_URI, "
    "'scenario_ids': sorted(config.SCENARIOS_BY_ID), "
    "'client_routes': sorted(rule.rule for rule in client_app.url_map.iter_rules())"
    "}))"
)


def load_config_with_environment(**overrides):
    environment = os.environ.copy()
    environment.update(overrides)
    result = subprocess.run(
        [sys.executable, "-c", CONFIG_QUERY],
        cwd=ROOT_DIR,
        env=environment,
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(result.stdout)


def run_config_with_environment(**overrides):
    environment = os.environ.copy()
    environment.update(overrides)
    return subprocess.run(
        [sys.executable, "-c", CONFIG_QUERY],
        cwd=ROOT_DIR,
        env=environment,
        capture_output=True,
        text=True,
    )


class ConfigurationTests(unittest.TestCase):
    def test_environment_overrides_update_derived_urls(self):
        with open(os.path.join(ROOT_DIR, "lab_settings.json"), encoding="utf-8") as settings_file:
            routes = json.load(settings_file)["routes"]
        routes["client"]["callback"] = "/return"
        config = load_config_with_environment(
            LAB_MODE="fixed",
            LAB_CLIENT_PORT="5123",
            LAB_ROUTES_JSON=json.dumps(routes),
        )

        self.assertEqual(config["mode"], "fixed")
        self.assertEqual(config["client_url"], f"http://{config['public_host']}:{config['client_port']}")
        self.assertEqual(
            config["callback"],
            config["client_url"] + config["routes"]["client"]["callback"],
        )
        self.assertIn(config["routes"]["client"]["callback"], config["client_routes"])

    def test_dashboard_scenarios_come_from_configuration(self):
        with open(os.path.join(ROOT_DIR, "lab_settings.json"), encoding="utf-8") as settings_file:
            script = json.load(settings_file)["scenarios"][0]["script"]
        scenarios = [{"id": "custom", "title": "Custom scenario", "script": script, "needs_listener": False}]
        config = load_config_with_environment(LAB_SCENARIOS_JSON=json.dumps(scenarios))

        self.assertEqual(config["scenario_ids"], ["custom"])

    def test_external_hosts_and_non_finite_timeouts_are_rejected(self):
        external_host = run_config_with_environment(LAB_PUBLIC_HOST="example.com")
        self.assertNotEqual(external_host.returncode, 0)
        self.assertIn("loopback", external_host.stderr)

        invalid_timeout = run_config_with_environment(LAB_HTTP_TIMEOUT="nan")
        self.assertNotEqual(invalid_timeout.returncode, 0)
        self.assertIn("timeouts must be positive", invalid_timeout.stderr)

    def test_routes_reject_queries_and_duplicates(self):
        with open(os.path.join(ROOT_DIR, "lab_settings.json"), encoding="utf-8") as settings_file:
            routes = json.load(settings_file)["routes"]
        routes["client"]["callback"] = "/callback?next=/"

        invalid_route = run_config_with_environment(LAB_ROUTES_JSON=json.dumps(routes))
        self.assertNotEqual(invalid_route.returncode, 0)
        self.assertIn("valid local path", invalid_route.stderr)

        routes["client"]["callback"] = routes["client"]["home"]
        duplicate_route = run_config_with_environment(LAB_ROUTES_JSON=json.dumps(routes))
        self.assertNotEqual(duplicate_route.returncode, 0)
        self.assertIn("must be unique", duplicate_route.stderr)


if __name__ == "__main__":
    unittest.main()
