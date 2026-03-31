#!/usr/bin/env python3
"""JSON report generator."""

import json
import os


def generate_json_report(report_data: dict, output_dir: str) -> str:
    output_path = os.path.join(output_dir, 'report.json')
    with open(output_path, 'w') as f:
        json.dump(report_data, f, indent=2)
    return output_path
