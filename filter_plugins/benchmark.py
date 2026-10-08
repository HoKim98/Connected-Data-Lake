from itertools import product
from typing import Any


class FilterModule:
    def filters(self):
        return {
            'build_pipeline_cmd': self.build_pipeline_cmd,
            'expand_factors': self.expand_factors,
        }

    @staticmethod
    def build_pipeline_cmd(
        pipeline: dict[str, Any],
        phase: str,
        commands: dict[str, dict[str, Any]],
        builtin_args: dict[str, str],
        dynstat_bin: str,
        output_dir: str,
        benchmark_id: str,
    ) -> str:
        '''Create a shell script pipeline'''
        command = ''
        for (index, step_name) in enumerate(pipeline['steps'], 1):
            # Get a command
            cmd_def = commands[step_name]

            # Append pipe
            if command:
                command += ' | '
            stats_dir = f'{output_dir}/stats/{benchmark_id}-{step_name}'
            command += f'{dynstat_bin} --output-dir {stats_dir!r}'

            # Append builtin arguments
            for key in sorted(builtin_args.keys()):
                value = builtin_args[key]
                command += f' --{key} {value}'

            # Capture stdout
            if index == len(pipeline['steps']):
                command += ' --capture-stdout'

            # Append command-line
            command += f' -- {cmd_def['run']}'

        # Append header
        if command:
            command = f'set -e -o pipefail && {command}'
        return command

    @staticmethod
    def expand_factors(
        vars: dict[str, Any],
        sets: dict[str, dict[str, list[dict[str, Any]]]] = None,
    ) -> dict[str, Any]:
        '''Generate every variable set of the given `vars` and `sets`.'''
        # Collect axes
        axes = []
        for key in sorted(vars.keys()):
            vals = vars[key]
            if not isinstance(vals, list):
                vals = [vals]
            axes.append([{key: v} for v in vals])

        # Apply sets
        if sets:
            for group_name in sorted(sets.keys()):
                group = sets[group_name]
                if not isinstance(group, list):
                    raise TypeError(
                        f'Variable set {group_name!r} takes a list of dict'
                    )
                axes.append(group)

        # Product
        results = []
        for index, combo in enumerate(product(*axes)):
            merged = {'benchmark_index': index}
            for part in combo:
                merged.update(part)
            results.append(merged)
        return results
