import unittest

import config
from auth_server.app import app


class AuthLoginRedirectTests(unittest.TestCase):
    def test_login_next_parameter_cannot_redirect_off_site(self):
        username, user = config.test_user("smoke")
        unsafe_targets = ("//example.test", "/\\example.test", "https://example.test")

        for target in unsafe_targets:
            with self.subTest(target=target):
                response = app.test_client().post(
                    config.ROUTES["auth"]["login"],
                    data={
                        "next": target,
                        "username": username,
                        "password": user["password"],
                    },
                )

                self.assertEqual(response.status_code, 302)
                self.assertEqual(response.headers["Location"], config.ROUTES["auth"]["home"])


if __name__ == "__main__":
    unittest.main()
