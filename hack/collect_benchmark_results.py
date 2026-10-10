#!/usr/bin/env python

import argparse
from collections.abc import MutableMapping
import csv
import glob
import json
import os
import re
import sys
from typing import Any, Generator

import tqdm


def flatten_json_dict(
    data,
    parent_key: str = '',
    sep: str = '_',
    ignore: re.Pattern | None = None,
) -> Generator[tuple[str, str], Any, None]:
    '''Flatten a json dictionary'''

    # Parse the input
    if not isinstance(data, MutableMapping):
        data = json.loads(data)

    # Check the input
    if not isinstance(data, MutableMapping):
        raise ValueError('expected a dict')

    # Flatten
    for k, v in data.items():
        # Create a unique key
        new_key = f'{parent_key}{sep}{k}' if parent_key else k

        # Skip the keys the ignore pattern finds
        if ignore is not None and ignore.search(new_key):
            continue

        # Operations: the last entry stands for the list
        if isinstance(v, list) and new_key == 'operations':
            v = v[-1]

        if isinstance(v, MutableMapping):
            # Dict: Flatten recursively
            yield from flatten_json_dict(
                v,
                parent_key=new_key,
                sep=sep,
                ignore=ignore,
            )
        else:
            # List and primitive: Stringify
            yield new_key, str(v)


def flatten_jsons_dict(
    data,
    path: str = '',
    sep: str = '_',
    ignore: re.Pattern | None = None,
) -> Generator[dict[str, str], Any, None]:
    '''Flatten a json stream dictionary'''

    # Parse the input
    if isinstance(data, list):
        lines = data
    elif isinstance(data, str):
        lines = data.splitlines()
    else:
        raise ValueError('expected a list')

    # Flatten
    for index, line in enumerate(lines):
        value = json.loads(line)
        value['__filepath'] = path
        value['__lineno'] = index
        value['__line_end'] = index + 1 == len(lines)
        yield dict(flatten_json_dict(value, sep=sep, ignore=ignore))


# Each 9-line `pidstat` report: the line of each metric group within the
# report, and the column names of its fields from the fourth token on.
PIDSTAT_FIELDS = (
    # CPU metrics
    (3, ('cpu_usr', 'cpu_sys', 'cpu_guest', 'cpu_wait', 'cpu_usage')),
    # Memory metrics
    (6, ('memory_minflt', 'memory_majflt', 'memory_vsz', 'memory_rss',
         'memory')),
    # Disk metrics
    (9, ('disk_kB_rd', 'disk_kB_wr', 'disk_kB_ccwr', 'disk_iodelay')),
)


def parse_pidstat(
    data: str,
    path: str = '',
) -> Generator[dict[str, str], Any, None]:
    '''Parse a `pidstat` data'''

    lines = data.splitlines()
    num_lines = (len(lines) - 2) // 9
    for index in range(num_lines):
        row = {
            '__filepath': path,
            '__lineno': index,
            '__line_end': index + 1 == num_lines
        }
        for offset, names in PIDSTAT_FIELDS:
            tokens = lines[9 * index + offset].split()
            row.update(zip(names, tokens[3:]))
        yield row


def flatten(
    data: str,
    path: str,
    sep: str = '_',
    ignore: re.Pattern | None = None,
) -> list[dict[str, str]]:
    '''Flatten a data with given type into its rows'''
    _, file_ext = os.path.splitext(path)
    match file_ext.lower():
        case '':
            raise ValueError('missing file extension')
        case '.json':
            row = dict(flatten_json_dict(data, sep=sep, ignore=ignore))
            row['__filepath'] = path
            return [row]
        case '.jsons':
            return list(
                flatten_jsons_dict(data, path=path, sep=sep, ignore=ignore)
            )
        case '.stat':
            return list(parse_pidstat(data, path=path))
        case _:
            raise ValueError('unknown file extension')


def main():
    # Define argument parser
    parser = argparse.ArgumentParser(
        description='Collect the given json data into a single `.csv` format',
    )
    parser.add_argument(
        '-i', '--input',
        type=str,
        required=True,
        help='Input file patterns (i.e.: "./benchmark/**/*.json")'
    )
    parser.add_argument(
        '--ignore',
        type=re.compile,
        required=False,
        help='Key patterns to ignore (i.e.: "^hostvars")'
    )

    # Parse arguments
    args = parser.parse_args()

    # List all files
    file_list = [
        path for path in glob.glob(args.input, recursive=True)
        if os.path.isfile(path)
    ]
    if not file_list:
        print(f'Zero files match {args.input!r}', file=sys.stderr)
        return
    print(f'Found {len(file_list)} files', file=sys.stderr)

    # Parse every file once, inferring the schema on the way
    print('Parsing schema', file=sys.stderr)
    fieldnames = set()
    rows = []
    num_parsed = 0
    for file_path in tqdm.tqdm(file_list, file=sys.stderr):
        with open(file_path, 'r', encoding='utf-8') as f:
            try:
                file_rows = flatten(f.read(), file_path, ignore=args.ignore)
            except ValueError as e:
                print(f'Skipping {file_path!r}: {e}', file=sys.stderr)
                continue
        for row in file_rows:
            fieldnames.update(row.keys())
        rows.extend(file_rows)
        num_parsed += 1
    print(f'Parsed {num_parsed} files', file=sys.stderr)

    # Check the schema
    if not fieldnames:
        print(f'Zero fields in {args.input!r}', file=sys.stderr)
        return

    # Write to `.csv` format
    print('Collecting data', file=sys.stderr)
    writer = csv.DictWriter(
        sys.stdout, fieldnames=sorted(fieldnames), extrasaction='ignore')
    writer.writeheader()
    writer.writerows(rows)

    # Complete
    print(
        f'Collected {num_parsed} files',
        file=sys.stderr,
    )


if __name__ == '__main__':
    main()
