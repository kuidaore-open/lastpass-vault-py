from lastpass_vault import LastPassVault, LastPassError
import getpass
import sys

def main():
    vault = LastPassVault()

    # Check if already logged in via CLI
    if not vault.is_logged_in():
        print("Not logged in to LastPass.")
        username = input("Enter LastPass username (email): ")
        password = getpass.getpass("Enter LastPass master password: ")
        
        print(f"Attempting to log in as {username}...")
        if vault.login(username, password):
            print("Login successful!")
        else:
            print("Login failed. Please check your credentials or MFA status.")
            sys.exit(1)
    else:
        print("Already logged in to LastPass.")

    # Synchronize
    print("Synchronizing vault...")
    vault.sync()

    # List items
    print("\nRecent items in your vault:")
    items = vault.list_items()
    for item in items[:5]: # Show only first 5 for demo
        print(f"- {item['name']} (User: {item['username']})")

    # Search example
    query = input("\nEnter a search term for your vault: ")
    results = vault.search(query)
    if results:
        print(f"Found {len(results)} matches:")
        for r in results:
            print(f"  [{r['id']}] {r['name']}")
            
        # Get password for the first result
        first_id = results[0]['id']
        password = vault.get_password(first_id)
        if password:
            print(f"Password for {results[0]['name']} retrieved successfully (not shown).")
        else:
            print(f"Failed to retrieve password for {results[0]['name']}.")
    else:
        print("No matches found.")

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nExiting...")
    except LastPassError as e:
        print(f"Error: {e}")
