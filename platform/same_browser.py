# SPDX-License-Identifier: AGPL-3.0-only
# SPDX-FileCopyrightText: the Looking Glass contributors
"""The name a phone's or tablet's browser sends when the person asks it for the desktop site.

Such a browser then calls itself a Linux computer, and a session bound to its browser would end. desktop_form() turns the mobile
text into the one text the same browser, in the same version, sends for the desktop site; auth.py accepts that pair and nothing
else. A row is here only where the browser's own source or its maker's page gives both texts in full. A browser or a shape that is
not here has no other form. Nothing is read from the page or from a header of its own."""
import re

# (the mobile text, whole; the desktop text, from its version numbers)
FORMS = (
    # Chrome for Android, phone and tablet. Read in Chromium 162: chrome/browser/android/content/content_utils.cc
    # (SetUserAgentOverride), components/embedder_support/user_agent_utils.cc, https://developer.chrome.com/blog/desktop-mode
    (re.compile(r"Mozilla/5\.0 \(Linux; Android 10; K\) AppleWebKit/537\.36 \(KHTML, like Gecko\) Chrome/([0-9]{2,4})\.0\.0\.0(?: Mobile)? Safari/537\.36"),
     "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{0}.0.0.0 Safari/537.36"),
    # Samsung Internet, phone and tablet. Read for version 30: https://developer.samsung.com/internet/user-agent-string-format.html
    (re.compile(r"Mozilla/5\.0 \(Linux; Android 10; K\) AppleWebKit/537\.36 \(KHTML, like Gecko\) SamsungBrowser/([0-9]{2,3}\.[0-9]) Chrome/([0-9]{2,4})\.0\.0\.0(?: Mobile)? Safari/537\.36"),
     "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/{0} Chrome/{1}.0.0.0 Safari/537.36"),
    # Firefox for Android; a tablet says "Mobile" too (nsHttpHandler.cpp). Read in Firefox 162 to 164: mobile/shared/modules/geckoview/GeckoViewSettings.sys.mjs
    # (getDesktopUserAgent), netwerk/protocol/http/nsHttpHandler.cpp
    (re.compile(r"Mozilla/5\.0 \(Android [1-9][0-9]; Mobile; rv:([0-9]{2,4}\.0)\) Gecko/\1 Firefox/\1"),
     "Mozilla/5.0 (X11; Linux x86_64; rv:{0}) Gecko/20100101 Firefox/{0}"),
)


def desktop_form(ua):
    """The one text this browser sends for the desktop site, or None."""
    for mobile, desktop in FORMS:
        m = mobile.fullmatch(ua)
        if m:
            return desktop.format(*m.groups())
    return None
