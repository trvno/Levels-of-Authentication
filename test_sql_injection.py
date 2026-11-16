# Import Python's unit testing framework.
import unittest

# Import our reusable SQL injection experiment.
from sql_injection_test import run_attack


# Create a class containing our SQL injection tests.
class SQLInjectionTests(unittest.TestCase):

    # Test SQL injection against the vulnerable system.
    def test_vulnerable_sql_injection(self):

        # Run the experiment and retrieve its results.
        normal, attack, user, control = run_attack("vulnerable")

        # Verify that an ordinary incorrect password is rejected.
        self.assertFalse(normal)

        # Verify that SQL injection bypasses authentication.
        self.assertTrue(attack)

        # Verify that the attacker authenticated as testuser.
        self.assertEqual(user, "testuser")

        # Verify that legitimate authentication still works.
        self.assertTrue(control)

    # Test SQL injection against the secure system.
    def test_secure_sql_injection(self):

        # Run the experiment and retrieve its results.
        normal, attack, user, control = run_attack("secure")

        # Verify that an ordinary incorrect password is rejected.
        self.assertFalse(normal)

        # Verify that the SQL injection attack is rejected.
        self.assertFalse(attack)

        # Verify that no user was authenticated by the attack.
        self.assertIsNone(user)

        # Verify that legitimate authentication still works.
        self.assertTrue(control)


# Run the tests when executing this file directly.
if __name__ == "__main__":
    unittest.main()
