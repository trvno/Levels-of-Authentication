# Import our authentication system.
from auth_system import AuthSystem

# Define our fictional account credentials.
username = "testuser"
correct_password = "demo12345"
incorrect_password = "wrongpassword"

# Define the SQL injection payload.
injected_username = "testuser' --"


# Create a reusable function to test either authentication mode.
def run_attack(mode):

    # Create a fresh authentication system.
    auth = AuthSystem(mode)

    # Register our fictional test account.
    auth.register(username, correct_password)

    # Display the authentication mode.
    print("\n" + mode.upper() + " AUTHENTICATION SYSTEM")

    # Attempt a normal login with an incorrect password.
    normal_success, message = auth.login(
        username, incorrect_password
    )

    # Display the normal login result.
    print("Normal login with incorrect password:", message)

    # Perform the SQL injection attack.
    attack_success, message = auth.login(
        injected_username, incorrect_password
    )

    # Display the attack details.
    print("\nSQL Injection Attack")
    print("Username:", injected_username)
    print("Password:", incorrect_password)
    print("Result:", message)

    # Save the authenticated user before the control experiment.
    authenticated_user = auth.current_user

    # Display whether the attack succeeded.
    if attack_success:
        print("ATTACK SUCCESSFUL: Authentication bypassed!")
    else:
        print("ATTACK FAILED: Authentication rejected.")

    # Display the authenticated account.
    print("Authenticated user:", authenticated_user)

    # Verify that legitimate authentication still works.
    control_success, message = auth.login(
        username, correct_password
    )

    # Display the control experiment result.
    print("\nControl Experiment")
    print("Normal login with correct password:", message)

    # Return the results for our automated tests.
    return (
        normal_success,
        attack_success,
        authenticated_user,
        control_success
    )


# Only run the demonstration when executing this file directly.
if __name__ == "__main__":

    # Test the vulnerable authentication system.
    vulnerable_results = run_attack("vulnerable")

    # Test the secure authentication system.
    secure_results = run_attack("secure")

    # Display the final comparison.
    print("\n" + "=" * 50)
    print("SQL INJECTION EXPERIMENT SUMMARY")
    print("Vulnerable results:", vulnerable_results)
    print("Secure results:", secure_results)
