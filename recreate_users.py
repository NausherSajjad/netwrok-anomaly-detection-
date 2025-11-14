#!/usr/bin/env python3
"""
Recreate default users with new bcrypt hashes
Run this after updating bcrypt version
"""

import sys
from auth import get_password_hash
from database import get_db

def recreate_default_users():
    """Recreate default admin and analyst users"""
    db = get_db()

    print("Recreating default users with new bcrypt hashes...")

    try:
        # Delete existing users first
        db.execute_query("DELETE FROM users WHERE username IN ('admin', 'analyst')")
        print("✓ Deleted old users")

        # Create new admin user
        admin_password_hash = get_password_hash("admin123")
        db.execute_query("""
            INSERT INTO users (username, email, password_hash, role, is_active)
            VALUES (%s, %s, %s, %s, %s)
        """, ('admin', 'admin@ndr.local', admin_password_hash, 'admin', True))
        print("✓ Created admin user (password: admin123)")

        # Create new analyst user
        analyst_password_hash = get_password_hash("analyst123")
        db.execute_query("""
            INSERT INTO users (username, email, password_hash, role, is_active)
            VALUES (%s, %s, %s, %s, %s)
        """, ('analyst', 'analyst@ndr.local', analyst_password_hash, 'analyst', True))
        print("✓ Created analyst user (password: analyst123)")

        print("\n✅ Default users recreated successfully!")
        print("\nYou can now login with:")
        print("  Username: admin    Password: admin123")
        print("  Username: analyst  Password: analyst123")

        return True

    except Exception as e:
        print(f"\n❌ Error recreating users: {e}")
        return False

if __name__ == "__main__":
    success = recreate_default_users()
    sys.exit(0 if success else 1)
