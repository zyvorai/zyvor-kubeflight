# Copyright 2026 Zyvor AI Labs · https://zyvor.dev
# SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0
"""PyInstaller entry point. kubeflight/__main__.py uses a relative import, which fails when it is the
frozen script itself ("attempted relative import with no known parent package"), so freeze this
absolute-import wrapper instead."""
from kubeflight.cli import main

raise SystemExit(main())
