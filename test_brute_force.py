# Import Python's built-in unit testing framework
import unittest

# Import our reusable brute-force attack function
from brute_force_test import run_attack


# Define a class containing our brute-force tests
class BruteForceTests(unittest.TestCase):

    # Test whether the vulnerable system allows repeated guesses
    def test_vulnerable_brute_force(self):

        # Run the attack and collect its results
        attempts, successful, locked = run_attack("vulnerable")

        # Verify that four login requests were submitted
        self.assertEqual(attempts, 4)

        # Verify that the attack successfully authenticated
        self.assertTrue(successful)

        # Verify that the account was not locked
        self.assertFalse(locked)

    # Test whether the secure system prevents repeated guesses
    def test_secure_brute_force(self):

        # Run the attack and collect its results
        attempts, successful, locked = run_attack("secure")

        # Verify that four login requests were submitted
        self.assertEqual(attempts, 4)

        # Verify that the attack failed to authenticate
        self.assertFalse(successful)

        # Verify that the account was locked
        self.assertTrue(locked)


# Run the tests when this file is executed directly
if __name__ == "__main__":
    unittest.main()
