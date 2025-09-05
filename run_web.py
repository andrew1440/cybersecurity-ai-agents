#!/usr/bin/env python3
"""
Cybersecurity AI Agents - Web Interface Runner
Run the web-based dashboard for the AI agents system
"""

import os
import sys

def main():
    """Main entry point for running the web interface"""
    print("Starting Cybersecurity AI Agents Web Interface")

    # Add the current directory to Python path
    current_dir = os.path.dirname(os.path.abspath(__file__))
    sys.path.insert(0, current_dir)

    # Add web directory to path and import
    web_dir = os.path.join(current_dir, 'web')
    sys.path.insert(0, web_dir)

    # Import and run the Flask app
    from app import app

    print("Web interface will be available at: http://localhost:5000")
    print("Dashboard: http://localhost:5000/")
    print("Press Ctrl+C to stop the server")

    try:
        app.run(
            host='0.0.0.0',
            port=5000,
            debug=True,
            use_reloader=False  # Disable reloader to avoid issues with threads
        )
    except KeyboardInterrupt:
        print("\nShutting down web interface...")
    except Exception as e:
        print(f"❌ Error starting web interface: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()