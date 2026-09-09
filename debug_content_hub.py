#!/usr/bin/env python3
"""Quick test for Content Hub endpoints and API versions."""
import argparse

from datacollector import get_credential
from sentinel_assessment import (
    DEFAULT_CONTENT_API_VERSIONS,
    list_content_products,
    list_content_templates,
)


def main() -> None:
    parser = argparse.ArgumentParser(description="Test Content Hub API versions")
    parser.add_argument("--subscription-id", required=True)
    parser.add_argument("--resource-group", required=True)
    parser.add_argument("--workspace-name", required=True)
    parser.add_argument("--api-version", action="append", default=[])
    parser.add_argument("--max-retries", type=int, default=0)
    parser.add_argument("--retry-base-delay", type=float, default=1.0)
    parser.add_argument("--retry-max-delay", type=float, default=4.0)
    args = parser.parse_args()

    versions = args.api_version or list(DEFAULT_CONTENT_API_VERSIONS)
    cred = get_credential()
    token = cred.get_token("https://management.azure.com/.default").token

    for version in versions:
        print(f"\n== Testing Content Hub API version {version} ==")
        try:
            templates = list_content_templates(
                args.subscription_id,
                args.resource_group,
                args.workspace_name,
                token,
                api_version=version,
                max_retries=args.max_retries,
                base_delay=args.retry_base_delay,
                max_delay=args.retry_max_delay,
            )
            products = list_content_products(
                args.subscription_id,
                args.resource_group,
                args.workspace_name,
                token,
                api_version=version,
                max_retries=args.max_retries,
                base_delay=args.retry_base_delay,
                max_delay=args.retry_max_delay,
            )
            print(f"Templates: {len(templates)}; Products: {len(products)}")
        except Exception as exc:
            print(f"Error: {exc}")


if __name__ == "__main__":
    main()
