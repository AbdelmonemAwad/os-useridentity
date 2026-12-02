#-
# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Abdelmonem Awad <eg2@live.com>
# Origin: os-useridentity (https://github.com/AbdelmonemAwad/os-useridentity). Any copy, port,
# translation or rewrite of this file, by any person or tool, must keep these lines and the
# BSD-2-Clause licence text; removing them infringes the author's copyright.
#
"""The sources beside the domain controllers (the plan's top-03): RADIUS accounting (radius.py) and
the captive portal's sessions (portal.py). Each says who is on which address; the collector judges
what they say as it judges the domain controllers' events, and the engine keeps the map."""
