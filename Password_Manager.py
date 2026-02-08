#!/usr/bin/env python3
"""
Secure Password Manager with RSA Encryption
"""

import os
import json
import hashlib
import getpass
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend


class PasswordManager:
    def __init__(self):
        self.data_file = "password_vault.enc"
        self.master_hash_file = "master.hash"
        self.key_file = "vault.key"
        self.master_password = None
        self.private_key = None
        self.public_key = None
        
    def hash_password(self, password):
        """Hash password using SHA-256"""
        return hashlib.sha256(password.encode()).hexdigest()
    
    def setup_master_password(self):
        """Set up master password for first-time use"""
        print("\n=== FIRST TIME SETUP ===")
        print("Please create a master password for your vault.")
        print("WARNING: If you forget this password, your data CANNOT be recovered!\n")
        
        while True:
            master = getpass.getpass("Enter master password: ")
            confirm = getpass.getpass("Confirm master password: ")
            
            if master == confirm and len(master) >= 6:
                # Save hashed master password
                with open(self.master_hash_file, 'w') as f:
                    f.write(self.hash_password(master))
                
                # Generate RSA key pair
                self.generate_keys(master)
                print("\n✓ Master password set successfully!")
                print("✓ Encryption keys generated!")
                return master
            elif len(master) < 6:
                print("❌ Password must be at least 6 characters. Try again.\n")
            else:
                print("❌ Passwords don't match. Try again.\n")
    
    def verify_master_password(self):
        """Verify master password"""
        if not os.path.exists(self.master_hash_file):
            return self.setup_master_password()
        
        print("\n=== PASSWORD VAULT ===")
        attempts = 3
        
        while attempts > 0:
            master = getpass.getpass("Enter master password: ")
            
            with open(self.master_hash_file, 'r') as f:
                stored_hash = f.read()
            
            if self.hash_password(master) == stored_hash:
                print("✓ Access granted!\n")
                self.load_keys(master)
                return master
            else:
                attempts -= 1
                if attempts > 0:
                    print(f"❌ Incorrect password. {attempts} attempt(s) remaining.\n")
                else:
                    print("❌ Access denied. Too many failed attempts.")
                    return None
        
        return None
    
    def generate_keys(self, master_password):
        """Generate RSA key pair and encrypt with master password"""
        # Generate RSA keys
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend()
        )
        public_key = private_key.public_key()
        
        # Derive encryption key from master password
        key = hashlib.sha256(master_password.encode()).digest()
        
        # Serialize and encrypt private key
        pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(key)
        )
        
        # Save encrypted private key
        with open(self.key_file, 'wb') as f:
            f.write(pem)
        
        self.private_key = private_key
        self.public_key = public_key
    
    def load_keys(self, master_password):
        """Load RSA keys using master password"""
        key = hashlib.sha256(master_password.encode()).digest()
        
        with open(self.key_file, 'rb') as f:
            pem = f.read()
        
        self.private_key = serialization.load_pem_private_key(
            pem,
            password=key,
            backend=default_backend()
        )
        self.public_key = self.private_key.public_key()
    
    def encrypt_password(self, password):
        """Encrypt password using RSA public key"""
        encrypted = self.public_key.encrypt(
            password.encode(),
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        # Convert to hex for storage
        return encrypted.hex()
    
    def decrypt_password(self, encrypted_hex):
        """Decrypt password using RSA private key"""
        encrypted = bytes.fromhex(encrypted_hex)
        decrypted = self.private_key.decrypt(
            encrypted,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        return decrypted.decode()
    
    def load_vault(self):
        """Load encrypted password vault"""
        if not os.path.exists(self.data_file):
            return {}
        
        with open(self.data_file, 'r') as f:
            return json.load(f)
    
    def save_vault(self, vault):
        """Save encrypted password vault"""
        with open(self.data_file, 'w') as f:
            json.dump(vault, f, indent=2)
    
    def add_password(self):
        """Add a new password entry"""
        vault = self.load_vault()
        
        print("\n=== ADD NEW PASSWORD ===")
        title = input("Enter title/name for this password: ").strip()
        
        if not title:
            print("❌ Title cannot be empty.")
            return
        
        if title in vault:
            overwrite = input(f"⚠ '{title}' already exists. Overwrite? (y/n): ")
            if overwrite.lower() != 'y':
                print("❌ Cancelled.")
                return
        
        username = input("Enter username/email (optional): ").strip()
        password = getpass.getpass("Enter password to store: ")
        notes = input("Enter notes (optional): ").strip()
        
        # Encrypt the password
        encrypted_password = self.encrypt_password(password)
        
        # Store entry
        vault[title] = {
            'username': username,
            'password': encrypted_password,
            'notes': notes
        }
        
        self.save_vault(vault)
        print(f"✓ Password for '{title}' saved successfully!")
    
    def list_passwords(self):
        """List all stored password titles"""
        vault = self.load_vault()
        
        if not vault:
            print("\n📭 Your vault is empty. No passwords stored yet.")
            return None
        
        print("\n=== YOUR PASSWORDS ===")
        titles = list(vault.keys())
        
        for idx, title in enumerate(titles, 1):
            username = vault[title].get('username', '')
            user_info = f" ({username})" if username else ""
            print(f"{idx}. {title}{user_info}")
        
        return titles
    
    def view_password(self):
        """View a specific password"""
        titles = self.list_passwords()
        
        if not titles:
            return
        
        print("\n" + "="*40)
        choice = input("Enter number to view (or 'q' to cancel): ").strip()
        
        if choice.lower() == 'q':
            return
        
        try:
            idx = int(choice) - 1
            if 0 <= idx < len(titles):
                title = titles[idx]
                vault = self.load_vault()
                entry = vault[title]
                
                # Decrypt password
                decrypted_password = self.decrypt_password(entry['password'])
                
                print(f"\n=== {title.upper()} ===")
                print(f"Username: {entry.get('username', 'N/A')}")
                print(f"Password: {decrypted_password}")
                if entry.get('notes'):
                    print(f"Notes: {entry['notes']}")
                print("="*40)
            else:
                print("❌ Invalid selection.")
        except ValueError:
            print("❌ Please enter a valid number.")
        except Exception as e:
            print(f"❌ Error decrypting password: {e}")
    
    def delete_password(self):
        """Delete a password entry"""
        titles = self.list_passwords()
        
        if not titles:
            return
        
        print("\n" + "="*40)
        choice = input("Enter number to delete (or 'q' to cancel): ").strip()
        
        if choice.lower() == 'q':
            return
        
        try:
            idx = int(choice) - 1
            if 0 <= idx < len(titles):
                title = titles[idx]
                confirm = input(f"⚠ Delete '{title}'? This cannot be undone! (y/n): ")
                
                if confirm.lower() == 'y':
                    vault = self.load_vault()
                    del vault[title]
                    self.save_vault(vault)
                    print(f"✓ '{title}' deleted successfully.")
                else:
                    print("❌ Cancelled.")
            else:
                print("❌ Invalid selection.")
        except ValueError:
            print("❌ Please enter a valid number.")
    
    def main_menu(self):
        """Display main menu"""
        while True:
            print("\n" + "="*40)
            print("PASSWORD MANAGER MENU")
            print("="*40)
            print("1. Add new password")
            print("2. View password")
            print("3. List all passwords")
            print("4. Delete password")
            print("5. Exit")
            print("="*40)
            
            choice = input("Select option (1-5): ").strip()
            
            if choice == '1':
                self.add_password()
            elif choice == '2':
                self.view_password()
            elif choice == '3':
                self.list_passwords()
                input("\nPress Enter to continue...")
            elif choice == '4':
                self.delete_password()
            elif choice == '5':
                print("\n👋 Goodbye! Your passwords are safe.")
                break
            else:
                print("❌ Invalid option. Please select 1-5.")
    
    def run(self):
        """Run the password manager"""
        print("="*40)
        print("SECURE PASSWORD MANAGER v1.0")
        print("="*40)
        
        # Verify master password
        master = self.verify_master_password()
        
        if master:
            self.master_password = master
            self.main_menu()
        else:
            print("\nExiting...")


if __name__ == "__main__":
    # Check if cryptography is installed
    try:
        from cryptography.hazmat.primitives.asymmetric import rsa
    except ImportError:
        print("ERROR: Required package 'cryptography' not installed.")
        print("Please install it using: pip install cryptography")
        exit(1)
    
    manager = PasswordManager()
    manager.run()