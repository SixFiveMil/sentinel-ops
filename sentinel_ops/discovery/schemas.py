"""JSON Schema validators for discovery output files."""

import json
from pathlib import Path
from typing import Dict, Any, List, Tuple


# Schema definitions for discovery outputs
TABLE_QUALITY_SCHEMA = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "Table Quality Discovery Output",
    "type": "object",
    "required": [
        "discovery_timestamp_utc",
        "workspace_id",
        "workspace_name",
        "tables_profiled",
        "tables",
        "discovery_duration_seconds",
    ],
    "properties": {
        "discovery_timestamp_utc": {"type": "string", "format": "date-time"},
        "workspace_id": {"type": "string"},
        "workspace_name": {"type": "string"},
        "tables_profiled": {"type": "integer", "minimum": 0},
        "tables": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["table_name", "record_count_24h", "last_event_utc"],
                "properties": {
                    "table_name": {"type": "string"},
                    "record_count_24h": {"type": "integer"},
                    "last_event_utc": {"type": "string"},
                },
            },
        },
        "discovery_duration_seconds": {"type": "number", "minimum": 0},
    },
}

ANALYTICS_RULES_SCHEMA = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "Analytics Rules Discovery Output",
    "type": "object",
    "required": [
        "discovery_timestamp_utc",
        "workspace_id",
        "workspace_name",
        "rules_discovered",
        "rules",
    ],
    "properties": {
        "discovery_timestamp_utc": {"type": "string", "format": "date-time"},
        "workspace_id": {"type": "string"},
        "workspace_name": {"type": "string"},
        "rules_discovered": {"type": "integer", "minimum": 0},
        "rules_enabled": {"type": "integer", "minimum": 0},
        "rules_disabled": {"type": "integer", "minimum": 0},
        "rules": {"type": "array", "items": {"type": "object"}},
    },
}

AUTOMATION_INVENTORY_SCHEMA = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "Automation Inventory Discovery Output",
    "type": "object",
    "required": [
        "discovery_timestamp_utc",
        "workspace_id",
        "workspace_name",
        "automation_rules_discovered",
        "playbooks_discovered",
    ],
    "properties": {
        "discovery_timestamp_utc": {"type": "string", "format": "date-time"},
        "workspace_id": {"type": "string"},
        "workspace_name": {"type": "string"},
        "automation_rules_discovered": {"type": "integer", "minimum": 0},
        "playbooks_discovered": {"type": "integer", "minimum": 0},
    },
}

INCIDENT_BASELINE_SCHEMA = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "Incident Baseline Discovery Output",
    "type": "object",
    "required": [
        "discovery_timestamp_utc",
        "workspace_id",
        "workspace_name",
        "analysis_period_days",
        "metrics",
    ],
    "properties": {
        "discovery_timestamp_utc": {"type": "string", "format": "date-time"},
        "workspace_id": {"type": "string"},
        "workspace_name": {"type": "string"},
        "analysis_period_days": {"type": "integer", "enum": [30, 60, 90]},
        "metrics": {"type": "object"},
    },
}

ENVIRONMENT_CONTEXT_SCHEMA = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "title": "Environment Context Discovery Output",
    "type": "object",
    "required": [
        "discovery_timestamp_utc",
        "workspace_id",
        "workspace_name",
        "systems_defined",
    ],
    "properties": {
        "discovery_timestamp_utc": {"type": "string", "format": "date-time"},
        "workspace_id": {"type": "string"},
        "workspace_name": {"type": "string"},
        "systems_defined": {"type": "integer", "minimum": 0},
        "schema_version": {"type": "string"},
    },
}


class SchemaValidator:
    """Simple JSON schema validator (basic implementation)."""
    
    @staticmethod
    def validate_basic_structure(
        data: Dict[str, Any],
        required_fields: List[str],
    ) -> Tuple[bool, List[str]]:
        """
        Validate that required fields exist in data.
        
        Args:
            data: Data to validate
            required_fields: List of required field names
            
        Returns:
            Tuple of (is_valid, list_of_errors)
        """
        errors: List[str] = []
        
        for field in required_fields:
            if field not in data:
                errors.append(f"Missing required field: {field}")
        
        return len(errors) == 0, errors
    
    @staticmethod
    def validate_table_quality(data: Dict[str, Any]) -> Tuple[bool, List[str]]:
        """Validate table quality output structure."""
        required = [
            "discovery_timestamp_utc",
            "workspace_id",
            "workspace_name",
            "tables_profiled",
            "tables",
        ]
        return SchemaValidator.validate_basic_structure(data, required)
    
    @staticmethod
    def validate_analytics_rules(data: Dict[str, Any]) -> Tuple[bool, List[str]]:
        """Validate analytics rules output structure."""
        required = [
            "discovery_timestamp_utc",
            "workspace_id",
            "workspace_name",
            "rules_discovered",
            "rules",
        ]
        return SchemaValidator.validate_basic_structure(data, required)
    
    @staticmethod
    def validate_automation_inventory(data: Dict[str, Any]) -> Tuple[bool, List[str]]:
        """Validate automation inventory output structure."""
        required = [
            "discovery_timestamp_utc",
            "workspace_id",
            "workspace_name",
            "automation_rules_discovered",
            "playbooks_discovered",
        ]
        return SchemaValidator.validate_basic_structure(data, required)
    
    @staticmethod
    def validate_incident_baseline(data: Dict[str, Any]) -> Tuple[bool, List[str]]:
        """Validate incident baseline output structure."""
        required = [
            "discovery_timestamp_utc",
            "workspace_id",
            "workspace_name",
            "analysis_period_days",
            "metrics",
        ]
        return SchemaValidator.validate_basic_structure(data, required)
    
    @staticmethod
    def validate_environment_context(data: Dict[str, Any]) -> Tuple[bool, List[str]]:
        """Validate environment context output structure."""
        required = [
            "discovery_timestamp_utc",
            "workspace_id",
            "workspace_name",
            "systems_defined",
        ]
        return SchemaValidator.validate_basic_structure(data, required)


def validate_json_file(
    file_path: Path,
    validator_func,
) -> Tuple[bool, List[str]]:
    """
    Load and validate a JSON file.
    
    Args:
        file_path: Path to JSON file
        validator_func: Validation function to call
        
    Returns:
        Tuple of (is_valid, list_of_errors)
    """
    errors: List[str] = []
    
    try:
        with open(file_path, 'r') as f:
            data = json.load(f)
    except FileNotFoundError:
        return False, [f"File not found: {file_path}"]
    except json.JSONDecodeError as e:
        return False, [f"Invalid JSON: {str(e)}"]
    except Exception as e:
        return False, [f"Error reading file: {str(e)}"]
    
    return validator_func(data)
