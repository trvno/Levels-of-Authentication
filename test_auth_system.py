import unittest
from auth_system import AuthSystem


class AuthTests(unittest.TestCase):
    def setUp(self):
        self.weak = AuthSystem('vulnerable')
        self.strong = AuthSystem('secure')
        for app in (self.weak, self.strong):
            self.assertTrue(app.register('gabriel', 'demo12345', 'user'))
            self.assertTrue(app.register('admin', 'admin12345', 'admin'))

    def test_01_password_storage(self):
        self.assertEqual(self.weak.stored_password('gabriel'), 'demo12345')
        self.assertNotIn('demo12345', self.strong.stored_password('gabriel'))

    def test_02_valid_login(self):
        self.assertTrue(self.weak.login('gabriel', 'demo12345')[0])
        self.assertTrue(self.strong.login('gabriel', 'demo12345')[0])

    def test_03_invalid_login(self):
        self.assertFalse(self.weak.login('gabriel', 'wrong')[0])
        self.assertFalse(self.strong.login('gabriel', 'wrong')[0])

    def test_04_failed_attempt_limit(self):
        for _ in range(3):
            self.weak.login('gabriel', 'wrong')
            self.strong.login('gabriel', 'wrong')
        self.assertTrue(self.weak.login('gabriel', 'demo12345')[0])
        self.assertFalse(self.strong.login('gabriel', 'demo12345')[0])

    def test_05_role_authorization(self):
        self.assertTrue(self.weak.login('gabriel', 'demo12345')[0])
        self.assertTrue(self.strong.login('gabriel', 'demo12345')[0])
        self.assertIn('ADMIN ONLY', self.weak.read_admin_message('gabriel'))
        self.assertIn('Access denied', self.strong.read_admin_message('gabriel'))
        self.assertTrue(self.strong.login('admin', 'admin12345')[0])
        self.assertIn('ADMIN ONLY', self.strong.read_admin_message('admin'))

    def test_06_password_policy(self):
        self.assertTrue(self.weak.register('Frank', '123'))
        self.assertFalse(self.strong.register('Frank', '123'))


if __name__ == '__main__':
    unittest.main()
