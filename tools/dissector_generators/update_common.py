# Wireshark - Network traffic analyzer
# By Gerald Combs <gerald@wireshark.org>
# Copyright 1998 Gerald Combs
#
# SPDX-License-Identifier: GPL-2.0-or-later
"""Common routines for the scripts run by weekly-updates.py."""

import sys
import time
import urllib.request


def fetch_url(url, user_agent, retry_count=3, timeout=60):
    """\
    Open a URL and return the response from urllib.request.urlopen on success or None on failure.
    retry_count attempts will be made.
    """
    headers = {'User-Agent': user_agent}
    attempts = max(retry_count, 1)
    for attempt in range(1, attempts + 1):
        try:
            req = urllib.request.Request(url, headers=headers)
            return urllib.request.urlopen(req, timeout=timeout)
        except OSError as e:
            # urllib.error.URLError and HTTPError are subclasses of OSError.
            print(f'Attempt {attempt}/{attempts} to fetch {url} failed: {e}', file=sys.stderr)
            if attempt < attempts:
                time.sleep(5 * attempt)
    return None
