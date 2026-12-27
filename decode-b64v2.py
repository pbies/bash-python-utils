#!/usr/bin/env python3

import base64
import sys

i=sys.argv[1]
o=sys.argv[2]

open(o,'wb').write(base64.b64decode(open(i,'rb').read()))
