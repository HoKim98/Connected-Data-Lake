import argparse
import sys

import pandas as pd
from scipy.stats import ttest_ind_from_stats


def main():
    # Define argument parser
    parser = argparse.ArgumentParser(
        description='Collect the given json data into a single `.csv` format',
    )
    parser.add_argument(
        '-i', '--input',
        type=str,
        required=True,
        help='Input file'
    )
    parser.add_argument(
        '-g', '--groups',
        type=str,
        required=True,
        help='Group names'
    )
    parser.add_argument(
        '-c', '--cases',
        type=str,
        default='cpu,memory',
        help='Statistical significance test cases'
    )
    parser.add_argument(
        'scenario1',
        type=str,
        help='Scenario 1'
    )
    parser.add_argument(
        'scenario2',
        type=str,
        help='Scenario 1'
    )

    # Parse arguments
    args = parser.parse_args()
    scenario1 = args.scenario1
    scenario2 = args.scenario2

    # Load dataset
    df = pd.read_csv(args.input)

    # Pick 2 scenarios
    df_scenario1 = df[df['scenario'] == scenario1]
    df_scenario2 = df[df['scenario'] == scenario2]

    # Group
    merged_df = pd.merge(df_scenario1, df_scenario2,
                         on=args.groups.split(','),
                         suffixes=(f'_{scenario1}', f'_{scenario2}'))

    # Execute Welch's t-test
    results = []
    for index, row in merged_df.iterrows():
        # Append group info
        result = {}
        for group_name in args.groups.split(','):
            result[group_name] = row[group_name]

        for case in args.cases.split(','):
            # Statistical significance test: {{ case }}
            t_stat, p_value = ttest_ind_from_stats(
                mean1=row[f'{case}_mean_{scenario1}'],
                std1=row[f'{case}_stddev_{scenario1}'],
                nobs1=row[f'{case}_count_{scenario1}'],
                mean2=row[f'{case}_mean_{scenario2}'],
                std2=row[f'{case}_stddev_{scenario2}'],
                nobs2=row[f'{case}_count_{scenario2}'],
                equal_var=False,  # Welch's t-test
            )

            # Commit
            result[f'{case}_ttest_stat'] = t_stat
            result[f'{case}_p_value'] = p_value
            result[f'{case}_significant95'] = p_value < 0.05

        # Commit
        results.append(result)

    # Complete
    results_df = pd.DataFrame(results)
    print(results_df.to_csv(index=False))
    print(results_df.to_string(index=False), file=sys.stderr)


if __name__ == '__main__':
    main()
