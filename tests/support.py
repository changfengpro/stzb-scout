import os
import tempfile


def temporary():
    return tempfile.TemporaryDirectory(prefix='stzb-scout-test-', dir='F:/temp' if os.name == 'nt' else None)
