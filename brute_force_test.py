# Import the authentication class from our existing program
from auth_system import AuthSystem

# Define our fictional test account credentials
username = "testuser"
correct_password = "demo12345"

# Define the list of passwords the attacker will guess
password_guesses = [
    "password",
    "123456",
    "letmein",
    "demo12345"
]


# Define a function that runs the attack against either mode
def run_attack(mode):

    # Initialize the authentication system using the selected mode
    auth = AuthSystem(mode)

    # Register our fictional test account
    auth.register(username, correct_password)

    # Display which authentication system we are testing
    print(f"\n{mode.upper()} AUTHENTICATION SYSTEM")
    print("Test account registered:", username)

    # Display the start of the attack
    print("\nStarting brute-force attack...")

    # Initialize variables to track the experiment results
    total_attempts = 0
    attack_successful = False
    account_locked = False

    # Loop through each password guess
    for attempt, guess in enumerate(password_guesses, start=1):

        # Record the current attempt number
        total_attempts = attempt

        # Attempt to log in using the current password guess
        success, message = auth.login(username, guess)

        # Display the result of the current attempt
        print(f"Attempt {attempt}: {guess} -> {message}")

        # Check whether the attack successfully authenticated
        if success:
            attack_successful = True
            print(f"Password found: {guess}")
            break

        # Check whether the account has been locked
        if "locked" in message.lower():
            account_locked = True
            break

    # Return the experiment results to the caller
    return total_attempts, attack_successful, account_locked


# Run the full experiment only when this script is executed directly
if __name__ == "__main__":

    # Run the attack against the vulnerable system
    vulnerable_results = run_attack("vulnerable")

    # Run the attack against the secure system
    secure_results = run_attack("secure")


    # Display the control experiment heading
    print("\nCONTROL EXPERIMENT")

    # Create a fresh secure authentication system
    control_auth = AuthSystem("secure")

    # Register the same fictional test account
    control_auth.register(username, correct_password)

    # Attempt to log in with the correct password immediately
    success, message = control_auth.login(username, correct_password)

    # Display the control experiment result
    print(f"Correct password on first attempt: {message}")


    # Display the final comparison heading
    print("\n========== EXPERIMENT SUMMARY ==========")

    # Extract the three results from the vulnerable experiment
    attempts, successful, locked = vulnerable_results

    # Display the vulnerable system results
    print("\nVulnerable System:")
    print(f"Login requests submitted: {attempts}")
    print(f"Attack successful: {successful}")
    print(f"Account locked: {locked}")

    # Extract the three results from the secure experiment
    attempts, successful, locked = secure_results

    # Display the secure system results
    print("\nSecure System:")
    print(f"Login requests submitted: {attempts}")
    print(f"Attack successful: {successful}")
    print(f"Account locked: {locked}")

    # Display the control experiment result
    print(f"\nControl experiment successful: {success}")
