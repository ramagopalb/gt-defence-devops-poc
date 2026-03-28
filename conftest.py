# Disable asyncio mode globally — not needed for these sync tests
import sys
import os

# Add POC_Project directory to sys.path so imports work from tests/
sys.path.insert(0, os.path.dirname(__file__))
