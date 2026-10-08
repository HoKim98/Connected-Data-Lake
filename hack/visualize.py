#!/usr/bin/env python

from matplotlib import pyplot as plt
from matplotlib.axes import Axes
from matplotlib.figure import Figure
import numpy as np
import pandas as pd

# Define a color map
COLOR_MAP = {
    'cdl/GET': '#0343DF',
    'cdl/PUT': '#E50000',
    'cdl/STAT': '#15B01A',
    'minio/GET': '#05DDDD',
    'minio/PUT': '#FF81C0',
    'minio/STAT': '#DBB40C',

    'usr/cdl/GET': '#069AF3',
    'usr/cdl/PUT': '#DD5843',
    'usr/cdl/STAT': '#C1F80A',
    'usr/minio/GET': '#97FFFF',
    'usr/minio/PUT': '#FFB2D8',
    'usr/minio/STAT': '#F3DC73',
}

# Each store with the bar slot of its GET bars; its PUT bars sit two slots on.
KINDS = (('cdl', 0), ('minio', 1))

# Define a size map
SIZE_MAP = {
    4096: '4KiB',
    16384: '16KiB',
    65536: '64KiB',
    262144: '256KiB',
    1048576: '1MiB',
    4194304: '4MiB',
    16777216: '16MiB',
}

# Four bars per object size: GET and PUT of each store.
WIDTH = 1.0 / (4 + 1)

# Import data
df = pd.read_csv('outputs.csv')
df = df.sort_values([
    'kind', 'type', 'duration_seconds', 'concurrency', 'obj_size',
])


# Lock the concurrency
df = df[df['concurrency'] == 20]


# Calculate the throughput
df['throughput'] = 8.0 * df['obj_size'] * df['requests'] / \
    (1000 * 1000 * df['duration_seconds'])


# Describe the data
def show_rel(
    df: pd.DataFrame, y: str, /,
    reverse: bool = False,
) -> None:
    df_cdl = df[df['kind'] == 'cdl'].reset_index(drop=True)
    df_minio = df[df['kind'] == 'minio'].reset_index(drop=True)

    if reverse:
        df_cdl['ratio'] = (100.0 * df_minio[y] / df_cdl[y]) - 100.0
    else:
        df_cdl['ratio'] = (100.0 * df_cdl[y] / df_minio[y]) - 100.0
    print(f'* {y} ratio (reverse={reverse})')
    print(df_cdl[['type', 'obj_size', 'ratio']])


show_rel(df, 'throughput')
show_rel(df, 'requests')
show_rel(df, 'dur_median_millis', reverse=True)
show_rel(df, 'dur_90_millis', reverse=True)
show_rel(df, 'dur_99_millis', reverse=True)
show_rel(df, 'ttfb_average_millis', reverse=True)
show_rel(df, 'avg_cpu')
show_rel(df, 'avg_mem')
show_rel(df, 'avg_cpu', reverse=True)
show_rel(df, 'avg_cpu_system', reverse=True)
show_rel(df, 'avg_mem', reverse=True)


def draw_sizes(
    ax: Axes, df: pd.DataFrame, y, /,
    types: tuple[str, ...] = ('GET', 'PUT'),
    prefix: str = '',
    shift: int = 0,
) -> None:
    '''Draws one bar per store, operation type and object size.

    `y` maps the rows of one store and type to the bar heights. A `prefix`
    picks the colors of a second layer, which leaves the legend to the first
    one, and a `shift` of one keeps the first tick, `0`, for the STAT bars.
    '''
    for kind, offset in KINDS:
        df_kind = df[df['kind'] == kind]
        for slot, type_ in zip((offset, offset + 2), types):
            rows = df_kind[df_kind['type'] == type_]
            label = f'{kind}/{type_}'
            ax.bar(shift + np.arange(len(rows)) + slot * WIDTH, y(rows),
                   WIDTH, label=None if prefix else label,
                   color=COLOR_MAP[f'{prefix}{label}'])

    x = [SIZE_MAP[size] for size in rows['obj_size']]
    if shift:
        x = ['0', *x]
    ax.set_xticks(np.arange(WIDTH, WIDTH + len(x), 1), x)


def draw_stat(
    ax: Axes, df: pd.DataFrame, y, /,
    prefix: str = '',
) -> None:
    '''Draws the STAT bar of each store at the `0` tick.'''
    for kind, offset in KINDS:
        rows = df[(df['kind'] == kind) & (df['type'] == 'STAT')]
        label = f'{kind}/STAT'
        ax.bar(offset * WIDTH, y(rows),
               WIDTH, label=None if prefix else label,
               color=COLOR_MAP[f'{prefix}{label}'])


def finish(
    fig: Figure, ax: Axes, /,
    path: str, xlabel: str, ylabel: str,
    legend: bool = True,
    log: bool = False,
) -> None:
    '''Labels the axes and writes the figure to `path`.'''
    ax.grid(which='both', axis='y')
    ax.set_axisbelow(True)

    ax.set_xlabel(xlabel)
    ax.set_ylabel(ylabel)
    if log:
        ax.set_yscale('log')

    if legend:
        ax.legend(loc='upper right')
    fig.savefig(path)


def figure(title: str) -> tuple[Figure, Axes]:
    '''Opens a figure with one titled plot.'''
    fig, ax = plt.subplots()
    ax.set_title(title)
    return fig, ax


for concurrency in df['concurrency'].unique():
    df_c = df[df['concurrency'] == concurrency]

    # Draw I/O throughput and latency
    for title, key, ylabel, name in (
        ('Average I/O Throughput', 'throughput',
         'Throughput (Mbps)', 'io-throughput'),
        ('I/O p50 Latency', 'dur_median_millis',
         'Latency (ms)', 'io-latency-p50'),
        ('I/O p90 Latency', 'dur_90_millis',
         'Latency (ms)', 'io-latency-p90'),
        ('I/O p99 Latency', 'dur_99_millis',
         'Latency (ms)', 'io-latency-p99'),
    ):
        fig, ax = figure(title)
        draw_sizes(ax, df_c, lambda rows: rows[key])
        finish(fig, ax, f'images/benchmark-{name}-c{concurrency}.svg',
               'Object Size', ylabel, log=True)

    # Draw GET TTFB latency
    fig, ax = figure('GET Operation\'s Average TTFB Latency')
    draw_sizes(ax, df_c, lambda rows: rows['ttfb_average_millis'],
               types=('GET',))
    finish(fig, ax, f'images/benchmark-get-ttfb-avg-c{concurrency}.svg',
           'Object Size', 'Latency (ms)')

    df_stat = df_c[df_c['type'] == 'STAT']
    x = list(df_stat['kind'])
    index = np.arange(len(x))

    # Draw STAT operations
    fig, ax = figure('STAT Operations')
    ax.bar(index, df_stat['requests'], 1.0 / (2 + 1))
    ax.set_xticks(index, x)
    finish(fig, ax, f'images/benchmark-stat-operations-c{concurrency}.svg',
           'Kind', 'Operations (obj/s)', legend=False)

    # Draw STAT latency
    fig, ax = figure('STAT Operation Latency')
    for slot, (key, color, label) in enumerate((
        ('dur_median_millis', 'b', 'p50'),
        ('dur_90_millis', 'g', 'p90'),
        ('dur_99_millis', 'r', 'p99'),
    )):
        ax.bar(index + slot * WIDTH, df_stat[key],
               WIDTH, color=color, label=label)
    kinds = list(df_stat['kind'].unique())
    ax.set_xticks(np.arange(WIDTH, WIDTH + len(kinds), 1), kinds)
    finish(fig, ax, f'images/benchmark-stat-latency-c{concurrency}.svg',
           'Kind', 'Latency (ms)')

    # Draw CPU usage: the user time layer under the system time layer
    fig, ax = figure('Average CPU usage')
    for prefix, key in (('usr/', 'avg_cpu'), ('', 'avg_cpu_system')):
        def cores(rows, key=key):
            return rows[key] / 100.0

        draw_sizes(ax, df_c, cores, prefix=prefix, shift=1)
        draw_stat(ax, df_c, cores, prefix=prefix)
    finish(fig, ax, f'images/benchmark-cpu-c{concurrency}.svg',
           'Object Size', 'CPU usage (cores/sec)')

    # Draw memory usage
    def mebibytes(rows):
        return rows['avg_mem'] / 1024.0

    fig, ax = figure('Average Memory usage')
    draw_sizes(ax, df_c, mebibytes, shift=1)
    draw_stat(ax, df_c, mebibytes)
    finish(fig, ax, f'images/benchmark-memory-c{concurrency}.svg',
           'Object Size', 'RAM usage (MiB)')
