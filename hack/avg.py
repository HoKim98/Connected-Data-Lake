#!/usr/bin/env python

import sys

import numpy as np


if __name__ == '__main__':
    arr = np.array([float(x) for x in sys.stdin])
    print(np.average(arr).item())
