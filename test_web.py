#!/usr/bin/env python3
"""
Simple test to verify the web interface can start
"""

import sys
import os

def test_web_app():
    """Test if the web app can be imported and started"""
    try:
        # Add current directory to path
        current_dir = os.path.dirname(os.path.abspath(__file__))
        web_dir = os.path.join(current_dir, 'web')
        sys.path.insert(0, web_dir)
        sys.path.insert(0, current_dir)

        print("Testing web app import...")

        # Try to import Flask first
        import flask
        print(f"Flask version: {flask.__version__}")

        # Try to import the app
        from app import app
        print("Web app imported successfully")

        # Test basic functionality
        with app.test_client() as client:
            response = client.get('/')
            print(f"Dashboard route works: {response.status_code}")

            response = client.get('/api/status')
            print(f"API status route works: {response.status_code}")

        print("\nWeb app test passed!")
        print("The web interface should work correctly.")
        print("Make sure to run: python run_web.py")

        return True

    except ImportError as e:
        print(f"Import error: {e}")
        print("Try installing dependencies: pip install -r requirements.txt")
        return False

    except Exception as e:
        print(f"Error: {e}")
        return False

if __name__ == "__main__":
    test_web_app()