#!/usr/bin/env python

import argparse
from collections.abc import MutableMapping
import csv
import glob
import json
import os
import sys
from typing import Any, Generator

from pyparsing import Regex
import tqdm


def flatten_json_dict(
    data,
    parent_key: str = '',
    sep: str = '_',
    ignore: Regex | None = None,
) -> Generator[tuple[str, str], Any, None]:
    '''Flatten a json dictionary'''

    # Parse the input
    if isinstance(data, MutableMapping):
        data = data
    else:
        data = json.loads(data)

    # Check the input
    if not isinstance(data, MutableMapping):
        raise ValueError('expected a dict')

    # Flatten
    for k, v in data.items():
        # Create a unique key
        new_key = f'{parent_key}{sep}{k}' if parent_key else k

        # Skip parsing ansible data
        if ignore is not None and ignore.matches(new_key):
            continue

        if isinstance(v, MutableMapping):
            # Dict: Flatten recursively
            for key, value in flatten_json_dict(
                v,
                parent_key=new_key,
                sep=sep,
                ignore=ignore,
            ):
                yield key, value
        elif isinstance(v, list):
            if new_key == 'operations':
                # Dict: Flatten recursively
                for key, value in flatten_json_dict(
                    v[-1],
                    parent_key=new_key,
                    sep=sep,
                    ignore=ignore,
                ):
                    yield key, value
            else:
                # List: Stringify
                yield new_key, str(v)
        else:
            # Primitive: Stringify
            yield new_key, str(v)


def flatten_jsons_dict(
    data,
    path: str = '',
    sep: str = '_',
    ignore: Regex | None = None,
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


def parse_pidstat(
    data: str,
    path: str = '',
) -> Generator[dict[str, str], Any, None]:
    '''Parse a `pidstat` data'''

    # Create a regex
    lines = data.splitlines()
    num_lines = (len(lines) - 2) // 9
    for index in range(num_lines):
        row = {
            '__filepath': path,
            '__lineno': index,
            '__line_end': index + 1 == num_lines
        }

        # Parse CPU metrics
        line = lines[9 * index + 3]
        tokens = [t for t in line.split(' ') if t]
        row['cpu_usr'] = tokens[3]
        row['cpu_sys'] = tokens[4]
        row['cpu_guest'] = tokens[5]
        row['cpu_wait'] = tokens[6]
        row['cpu_usage'] = tokens[7]

        # Parse Memory metrics
        line = lines[9 * index + 6]
        tokens = [t for t in line.split(' ') if t]
        row['memory_minflt'] = tokens[3]
        row['memory_majflt'] = tokens[4]
        row['memory_vsz'] = tokens[5]
        row['memory_rss'] = tokens[6]
        row['memory'] = tokens[7]

        # Parse Disk metrics
        line = lines[9 * index + 9]
        tokens = [t for t in line.split(' ') if t]
        row['disk_kB_rd'] = tokens[3]
        row['disk_kB_wr'] = tokens[4]
        row['disk_kB_ccwr'] = tokens[5]
        row['disk_iodelay'] = tokens[6]
        yield row


def flatten(
    data: str,
    path: str,
    sep: str = '_',
    ignore: Regex | None = None,
) -> dict[str, str] | list[dict[str, str]]:
    '''Flatten a data with given type'''
    _, file_ext = os.path.splitext(path)
    match file_ext.lower():
        case '':
            raise ValueError('missing file extension')
        case '.json':
            row = dict(flatten_json_dict(data, sep=sep, ignore=ignore))
            row['__filepath'] = path
            return row
        case '.jsons':
            return list(flatten_jsons_dict(data, path=path, sep=sep, ignore=ignore))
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
        type=Regex,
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
        print(f'Could not found the files: {args.input!r}', file=sys.stderr)
        return
    print(f'Found {len(file_list)} files', file=sys.stderr)

    # Infer the schema
    print('Parsing schema', file=sys.stderr)
    fieldnames = set()
    valid_file_list = list()
    for file_path in tqdm.tqdm(file_list, file=sys.stderr):
        with open(file_path, 'r', encoding='utf-8') as f:
            try:
                data = flatten(f.read(), file_path, ignore=args.ignore)
                if isinstance(data, dict):
                    fieldnames.update(data.keys())
                elif isinstance(data, list):
                    for row in data:
                        fieldnames.update(row.keys())
                else:
                    raise ValueError('Invalid flattened data type')
                valid_file_list.append(file_path)
            except ValueError as e:
                print(
                    f'Could not parse the data: {e}: {file_path!r}; ignoring...', file=sys.stderr)
    print(f'Parsed {len(valid_file_list)} files', file=sys.stderr)

    # Sort keys
    fieldnames = sorted(list(fieldnames))
    if not fieldnames:
        print(f'Could not infer the schema: {args.input!r}', file=sys.stderr)
        return

    # Write to `.csv` format
    print('Collecting data', file=sys.stderr)
    writer = csv.DictWriter(
        sys.stdout, fieldnames=fieldnames, extrasaction='ignore')
    writer.writeheader()
    for file_path in tqdm.tqdm(valid_file_list, file=sys.stderr):
        with open(file_path, 'r', encoding='utf-8') as fin:
            try:
                data = flatten(fin.read(), file_path)
            except ValueError:
                continue

            if isinstance(data, dict):
                writer.writerow(data)
            elif isinstance(data, list):
                for row in data:
                    writer.writerow(row)
            else:
                raise ValueError('Invalid flattened data type')

    # Complete
    print(
        f'Collected {len(valid_file_list)} files',
        file=sys.stderr,
    )


if __name__ == '__main__':
    main()
