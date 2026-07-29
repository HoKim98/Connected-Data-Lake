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


# Describe about the data
def show_rel(
    df: pd.DataFrame, y: str, /,
    reverse: bool = False,
) -> None:
    df_cdl = df[df['kind'] == 'cdl'].reset_index(drop=True)
    df_minio = df[df['kind'] == 'minio'].reset_index(drop=True)
    assert len(df_cdl) == len(df_minio)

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


# Draw I/O throughput
def draw_io_throughput(
    fig: Figure, ax: Axes, /,
    df: pd.DataFrame | pd.Series, path: str,
):
    num_category = 4
    width = 1.0 / (num_category + 1)

    def get_y(df: pd.DataFrame | pd.Series):
        return df['throughput']

    def draw_by(df: pd.DataFrame | pd.Series, kind: str, offset: int):
        df_get = df[df['type'] == 'GET']
        df_put = df[df['type'] == 'PUT']
        assert len(df_get) == len(df_put)

        y_get = get_y(df_get)
        y_put = get_y(df_put)

        x = [SIZE_MAP[size] for size in df_get['obj_size']]
        index = np.arange(len(x))

        label = f'{kind}/GET'
        color = COLOR_MAP[label]
        ax.bar(index + offset * width, y_get,
               width, label=label, color=color)

        label = f'{kind}/PUT'
        color = COLOR_MAP[label]
        ax.bar(index + (offset + 2) * width, y_put,
               width, label=label, color=color)

        ax.set_xticks(np.arange(width, width + len(x), 1), x)

    draw_by(df[df['kind'] == 'cdl'], 'cdl', 0)
    draw_by(df[df['kind'] == 'minio'], 'minio', 1)

    ax.grid(which='both', axis='y')
    ax.set_axisbelow(True)

    ax.set_xlabel('Object Size')
    ax.set_ylabel('Throughput (Mbps)')
    ax.set_yscale('log')

    ax.legend(loc='upper right')
    fig.savefig(path)


for concurrency in df['concurrency'].unique():
    fig, ax = plt.subplots()
    ax.set_title('Average I/O Throughput')
    draw_io_throughput(
        fig, ax,
        df=df[df['concurrency'] == concurrency],
        path=f'images/benchmark-io-throughput-c{concurrency}.svg',
    )


# Draw I/O latency
def draw_io_latency(
    fig: Figure, ax: Axes, /,
    df: pd.DataFrame | pd.Series, path: str,
    key: str,
):
    num_category = 4
    width = 1.0 / (num_category + 1)

    def get_y(df: pd.DataFrame | pd.Series):
        return df[key]

    def draw_by(df: pd.DataFrame | pd.Series, kind: str, offset: int):
        df_get = df[df['type'] == 'GET']
        df_put = df[df['type'] == 'PUT']
        assert len(df_get) == len(df_put)

        y_get = get_y(df_get)
        y_put = get_y(df_put)

        x = [SIZE_MAP[size] for size in df_get['obj_size']]
        index = np.arange(len(x))

        label = f'{kind}/GET'
        color = COLOR_MAP[label]
        ax.bar(index + offset * width, y_get,
               width, label=label, color=color)

        label = f'{kind}/PUT'
        color = COLOR_MAP[label]
        ax.bar(index + (offset + 2) * width, y_put,
               width, label=label, color=color)

        ax.set_xticks(np.arange(width, width + len(x), 1), x)

    draw_by(df[df['kind'] == 'cdl'], 'cdl', 0)
    draw_by(df[df['kind'] == 'minio'], 'minio', 1)

    ax.grid(which='both', axis='y')
    ax.set_axisbelow(True)

    ax.set_xlabel('Object Size')
    ax.set_ylabel('Latency (ms)')
    ax.set_yscale('log')

    ax.legend(loc='upper right')
    fig.savefig(path)


for concurrency in df['concurrency'].unique():
    fig, ax = plt.subplots()
    ax.set_title('I/O p50 Latency')
    draw_io_latency(
        fig, ax,
        df=df[df['concurrency'] == concurrency],
        key='dur_median_millis',
        path=f'images/benchmark-io-latency-p50-c{concurrency}.svg',
    )

    fig, ax = plt.subplots()
    ax.set_title('I/O p90 Latency')
    draw_io_latency(
        fig, ax,
        df=df[df['concurrency'] == concurrency],
        key='dur_90_millis',
        path=f'images/benchmark-io-latency-p90-c{concurrency}.svg',
    )

    fig, ax = plt.subplots()
    ax.set_title('I/O p99 Latency')
    draw_io_latency(
        fig, ax,
        df=df[df['concurrency'] == concurrency],
        key='dur_99_millis',
        path=f'images/benchmark-io-latency-p99-c{concurrency}.svg',
    )


# Draw GET TTFB latency
def draw_get_ttfb_latency(
    fig: Figure, ax: Axes, /,
    df: pd.DataFrame | pd.Series, path: str,
):
    num_category = 4
    width = 1.0 / (num_category + 1)

    def get_y(df: pd.DataFrame | pd.Series):
        return df['ttfb_average_millis']

    def draw_by(df: pd.DataFrame | pd.Series, kind: str, offset: int):
        df_get = df[df['type'] == 'GET']

        y_get = get_y(df_get)

        x = [SIZE_MAP[size] for size in df_get['obj_size']]
        index = np.arange(len(x))

        label = f'{kind}/GET'
        color = COLOR_MAP[label]
        ax.bar(index + offset * width, y_get,
               width, label=label, color=color)

        ax.set_xticks(np.arange(width, width + len(x), 1), x)

    draw_by(df[df['kind'] == 'cdl'], 'cdl', 0)
    draw_by(df[df['kind'] == 'minio'], 'minio', 1)

    ax.grid(which='both', axis='y')
    ax.set_axisbelow(True)

    ax.set_xlabel('Object Size')
    ax.set_ylabel('Latency (ms)')
    # ax.set_yscale('log')

    ax.legend(loc='upper right')
    fig.savefig(path)


for concurrency in df['concurrency'].unique():
    fig, ax = plt.subplots()
    ax.set_title('GET Operation\'s Average TTFB Latency')
    draw_get_ttfb_latency(
        fig, ax,
        df=df[df['concurrency'] == concurrency],
        path=f'images/benchmark-get-ttfb-avg-c{concurrency}.svg',
    )


# Draw STAT operations
def draw_stat_operations(
    fig: Figure, ax: Axes, /,
    df: pd.DataFrame | pd.Series, path: str,
):
    num_category = 2
    width = 1.0 / (num_category + 1)

    def get_y(df: pd.DataFrame | pd.Series):
        return df['requests']

    def draw_by(df: pd.DataFrame | pd.Series):
        df_stat = df[df['type'] == 'STAT']

        y_stat = get_y(df_stat)

        x = list(df_stat['kind'])
        index = np.arange(len(x))

        ax.bar(index, y_stat, width)

        ax.set_xticks(np.arange(0, len(x), 1), x)

    draw_by(df)

    ax.grid(which='both', axis='y')
    ax.set_axisbelow(True)

    ax.set_xlabel('Kind')
    ax.set_ylabel('Operations (obj/s)')
    # ax.set_yscale('log')

    fig.savefig(path)


for concurrency in df['concurrency'].unique():
    fig, ax = plt.subplots()
    ax.set_title('STAT Operations')
    draw_stat_operations(
        fig, ax,
        df=df[df['concurrency'] == concurrency],
        path=f'images/benchmark-stat-operations-c{concurrency}.svg',
    )


# Draw STAT latency
def draw_stat_latency(
    fig: Figure, ax: Axes, /,
    df: pd.DataFrame | pd.Series, path: str,
):
    num_category = 4
    width = 1.0 / (num_category + 1)

    df = df[df['type'] == 'STAT']

    def draw_by(df: pd.DataFrame | pd.Series):
        df_stat = df[df['type'] == 'STAT']

        y_p50 = df_stat['dur_median_millis']
        y_p90 = df_stat['dur_90_millis']
        y_p99 = df_stat['dur_99_millis']

        x = list(df_stat['kind'])
        index = np.arange(len(x))

        ax.bar(index + 0 * width, y_p50,
               width, color='b', label='p50')
        ax.bar(index + 1 * width, y_p90,
               width, color='g', label='p90')
        ax.bar(index + 2 * width, y_p99,
               width, color='r', label='p99')

    draw_by(df)

    x = list(df['kind'].unique())
    ax.set_xticks(np.arange(width, width + len(x), 1), x)

    ax.grid(which='both', axis='y')
    ax.set_axisbelow(True)

    ax.set_xlabel('Kind')
    ax.set_ylabel('Operations (obj/s)')
    # ax.set_yscale('log')

    ax.legend(loc='upper right')
    fig.savefig(path)


for concurrency in df['concurrency'].unique():
    fig, ax = plt.subplots()
    ax.set_title('STAT Operation Latency')
    draw_stat_latency(
        fig, ax,
        df=df[df['concurrency'] == concurrency],
        path=f'images/benchmark-stat-latency-c{concurrency}.svg',
    )


# Draw CPU Usage
def draw_cpu(
    fig: Figure, ax: Axes, /,
    df: pd.DataFrame | pd.Series, path: str,
):
    num_category_io = 4
    width_io = 1.0 / (num_category_io + 1)

    def get_y(df: pd.DataFrame | pd.Series, y: str, /):
        return df[y] / 100.0

    def draw_io_by(
        df: pd.DataFrame | pd.Series,
        kind: str,
        offset: int,
        prefix: str, y: str,
    ):
        df_get = df[df['type'] == 'GET']
        df_put = df[df['type'] == 'PUT']
        assert len(df_get) == len(df_put)

        # Use stacked bar
        y_get = get_y(df_get, y)
        y_put = get_y(df_put, y)

        x = [SIZE_MAP[size] for size in df_get['obj_size']]
        index = np.arange(len(x))

        label = f'{kind}/GET'
        color = COLOR_MAP[f'{prefix}{label}']
        label = label if not prefix else None
        ax.bar(1 + index + offset * width_io, y_get,
               width_io, label=label, color=color)

        label = f'{kind}/PUT'
        color = COLOR_MAP[f'{prefix}{label}']
        label = label if not prefix else None
        ax.bar(1 + index + (offset + 2) * width_io, y_put,
               width_io, label=label, color=color)

        x = ['0', *x]
        ax.set_xticks(np.arange(width_io, width_io + len(x), 1), x)

    def draw_stat_by(
        df: pd.DataFrame | pd.Series,
        kind: str,
        offset: int,
        prefix: str, y: str,
    ):
        df_stat = df[df['type'] == 'STAT']

        y_put = get_y(df_stat, y)

        x = ['0']
        index = np.arange(len(x))

        label = f'{kind}/STAT'
        color = COLOR_MAP[f'{prefix}{label}']
        label = label if not prefix else None
        ax.bar(index + offset * width_io, y_put,
               width_io, label=label, color=color)

    for prefix, y in [('usr/', 'avg_cpu'), ('', 'avg_cpu_system')]:
        draw_io_by(df[df['kind'] == 'cdl'], 'cdl', 0, prefix, y)
        draw_io_by(df[df['kind'] == 'minio'], 'minio', 1, prefix, y)

        draw_stat_by(df[df['kind'] == 'cdl'], 'cdl', 0, prefix, y)
        draw_stat_by(df[df['kind'] == 'minio'], 'minio', 1, prefix, y)

    ax.grid(which='both', axis='y')
    ax.set_axisbelow(True)

    ax.set_xlabel('Object Size')
    ax.set_ylabel('CPU usage (cores/sec)')

    ax.legend(loc='upper right')
    fig.savefig(path)


for concurrency in df['concurrency'].unique():
    fig, ax = plt.subplots()
    ax.set_title('Average CPU usage')
    draw_cpu(
        fig, ax,
        df=df[df['concurrency'] == concurrency],
        path=f'images/benchmark-cpu-c{concurrency}.svg',
    )


# Draw Memory Usage
def draw_memory(
    fig: Figure, ax: Axes, /,
    df: pd.DataFrame | pd.Series, path: str,
):
    num_category_io = 4
    width_io = 1.0 / (num_category_io + 1)

    def get_y(df: pd.DataFrame | pd.Series):
        return df['avg_mem'] / 1024.0  # MiB

    def draw_io_by(df: pd.DataFrame | pd.Series, kind: str, offset: int):
        df_get = df[df['type'] == 'GET']
        df_put = df[df['type'] == 'PUT']
        assert len(df_get) == len(df_put)

        y_get = get_y(df_get)
        y_put = get_y(df_put)

        x = [SIZE_MAP[size] for size in df_get['obj_size']]
        index = np.arange(len(x))

        label = f'{kind}/GET'
        color = COLOR_MAP[label]
        ax.bar(1 + index + offset * width_io, y_get,
               width_io, label=label, color=color)

        label = f'{kind}/PUT'
        color = COLOR_MAP[label]
        ax.bar(1 + index + (offset + 2) * width_io, y_put,
               width_io, label=label, color=color)

        x = ['0', *x]
        ax.set_xticks(np.arange(width_io, width_io + len(x), 1), x)

    def draw_stat_by(df: pd.DataFrame | pd.Series, kind: str, offset: int):
        df_stat = df[df['type'] == 'STAT']

        y_put = get_y(df_stat)

        x = ['0']
        index = np.arange(len(x))

        label = f'{kind}/STAT'
        color = COLOR_MAP[label]
        ax.bar(index + offset * width_io, y_put,
               width_io, label=label, color=color)

    draw_io_by(df[df['kind'] == 'cdl'], 'cdl', 0)
    draw_io_by(df[df['kind'] == 'minio'], 'minio', 1)

    draw_stat_by(df[df['kind'] == 'cdl'], 'cdl', 0)
    draw_stat_by(df[df['kind'] == 'minio'], 'minio', 1)

    ax.grid(which='both', axis='y')
    ax.set_axisbelow(True)

    ax.set_xlabel('Object Size')
    ax.set_ylabel('RAM usage (MiB)')

    ax.legend(loc='upper right')
    fig.savefig(path)


for concurrency in df['concurrency'].unique():
    fig, ax = plt.subplots()
    ax.set_title('Average Memory usage')
    draw_memory(
        fig, ax,
        df=df[df['concurrency'] == concurrency],
        path=f'images/benchmark-memory-c{concurrency}.svg',
    )
