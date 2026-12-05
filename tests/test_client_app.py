import unittest
from unittest.mock import Mock, patch

import config
import requests
from client_app.app import app


class ClientCallbackTests(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()
        with self.client.session_transaction() as browser_session:
            browser_session["oauth_state"] = "expected-state"
            browser_session["oauth_nonce"] = "expected-nonce"
            browser_session["pkce_verifier"] = "expected-verifier"

    @patch("client_app.app.validate_id_token", return_value={"sub": "expected-user"})
    @patch("client_app.app.requests.get")
    @patch("client_app.app.requests.post")
    def test_userinfo_subject_must_match_id_token(
        self, post, get, validate_id_token
    ):
        post.return_value.status_code = 200
        post.return_value.json.return_value = {
            "access_token": "access-token",
            "id_token": "id-token",
        }
        get.return_value.raise_for_status.return_value = None
        get.return_value.json.return_value = {
            "sub": "different-user",
            "name": "Other User",
            "email": "other@example.test",
        }

        callback_url = f"{config.ROUTES['client']['callback']}?code=code&state=expected-state"
        response = self.client.get(callback_url)

        self.assertEqual(response.status_code, 502)
        self.assertIn(b"UserInfo subject does not match", response.data)

    @patch("client_app.app.validate_id_token", return_value={"sub": "expected-user"})
    @patch("client_app.app.requests.get")
    @patch("client_app.app.requests.post")
    def test_userinfo_network_errors_are_reported(
        self, post, get, validate_id_token
    ):
        post.return_value.status_code = 200
        post.return_value.json.return_value = {
            "access_token": "access-token",
            "id_token": "id-token",
        }
        get.side_effect = requests.ConnectionError("offline")

        callback_url = f"{config.ROUTES['client']['callback']}?code=code&state=expected-state"
        response = self.client.get(callback_url)

        self.assertEqual(response.status_code, 502)
        self.assertIn(b"Could not retrieve user information", response.data)


class LabDashboardTests(unittest.TestCase):
    def setUp(self):
        self.client = app.test_client()

    @patch("client_app.app.ensure_attacker_listener")
    @patch("client_app.app.subprocess.run")
    @patch("client_app.app.requests.get")
    def test_fixed_mode_labels_blocked_scenario(
        self, get, run, ensure_attacker_listener
    ):
        get.return_value.json.return_value = {"mode": "fixed"}
        run.return_value = Mock(returncode=0, stdout="BLOCKED at /authorize", stderr="")

        with patch.object(config, "MODE", "fixed"):
            self.client.get(config.ROUTES["client"]["lab"])
            with self.client.session_transaction() as browser_session:
                csrf_token = browser_session["lab_csrf_token"]

            response = self.client.post(
                config.ROUTES["client"]["lab"],
                data={"csrf_token": csrf_token, "scenario": "redirect_uri"},
            )

        page = response.get_data(as_text=True)
        self.assertIn("redirect_uri manipulation — blocked</h3>", page)
        self.assertNotIn("redirect_uri manipulation — completed</h3>", page)


if __name__ == "__main__":
    unittest.main()
