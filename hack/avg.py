#!/usr/bin/env python

import statistics
import sys


if __name__ == '__main__':
    print(statistics.fmean(float(x) for x in sys.stdin))
