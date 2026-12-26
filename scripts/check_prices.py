#!/usr/bin/env python3
import argparse
import json
import math
import re
import sys
from datetime import date, datetime, timezone
from pathlib import Path

DATE_PATTERN = re.compile(r"^\d{4}-\d{2}-\d{2}$")
TOP_LEVEL_KEYS = {"as_of", "currency", "unit", "models"}
MODEL_KEYS = {"input_per_mtok", "output_per_mtok", "cached_input_per_mtok"}


class DuplicateKeyError(ValueError):
    pass


def reject_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise DuplicateKeyError(f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def reject_constant(token):
    raise ValueError(f"invalid JSON number {token}")


def json_type(value):
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, str):
        return "string"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return type(value).__name__


def load_json(path):
    raw = path.read_bytes()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as err:
        raise ValueError(f"file is not valid UTF-8: {err}") from err
    try:
        return json.loads(
            text,
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
        )
    except (json.JSONDecodeError, DuplicateKeyError, ValueError) as err:
        raise ValueError(f"invalid JSON: {err}") from err


def parse_date(text):
    if not DATE_PATTERN.fullmatch(text):
        return None
    try:
        return date.fromisoformat(text)
    except ValueError:
        return None


def validate_rate(errors, model, field, value):
    if value is None:
        errors.append(f"model {model!r}: {field} must be a number, got null")
        return False
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        errors.append(
            f"model {model!r}: {field} must be a number, got {json_type(value)}"
        )
        return False
    try:
        finite = math.isfinite(value)
    except OverflowError:
        finite = False
    if not finite:
        errors.append(f"model {model!r}: {field} must be a finite number")
        return False
    if value < 0:
        errors.append(f"model {model!r}: {field} must be >= 0, got {value}")
        return False
    return True


def validate_document(document, today, max_age_days, warn_only):
    errors = []
    warnings = []
    as_of_text = "n/a"
    age_text = "n/a"
    model_count = "n/a"

    if not isinstance(document, dict):
        errors.append(
            f"top-level JSON value must be an object, got {json_type(document)}"
        )
        return as_of_text, age_text, model_count, errors, warnings

    for key in sorted(document):
        if key not in TOP_LEVEL_KEYS:
            errors.append(f"unexpected top-level field {key!r}")

    if "as_of" not in document:
        errors.append("missing required string field 'as_of'")
    elif document["as_of"] is None:
        errors.append("as_of must not be null")
    elif not isinstance(document["as_of"], str):
        errors.append(
            f"as_of must be a string in YYYY-MM-DD format, got {json_type(document['as_of'])}"
        )
    else:
        as_of_text = document["as_of"]
        parsed = parse_date(as_of_text)
        if parsed is None:
            errors.append(f"as_of {as_of_text!r} is not a valid YYYY-MM-DD date")
        else:
            age = (today - parsed).days
            age_text = str(age)
            if parsed > today:
                errors.append(
                    f"as_of {as_of_text} is in the future (today {today.isoformat()})"
                )
            elif age > max_age_days:
                message = (
                    f"as_of {as_of_text} is {age} days old (max {max_age_days})"
                )
                if warn_only:
                    warnings.append(message)
                else:
                    errors.append(message)

    if "currency" in document:
        currency = document["currency"]
        if currency is None:
            errors.append("currency must not be null")
        elif not isinstance(currency, str) or currency != "USD":
            errors.append(
                f"currency must be 'USD', got {json_type(currency)} {currency!r}"
            )
    else:
        warnings.append("missing optional field 'currency' (expected 'USD')")

    if "unit" in document:
        unit = document["unit"]
        if unit is None:
            errors.append("unit must not be null")
        elif not isinstance(unit, str) or unit != "per_million_tokens":
            errors.append(
                f"unit must be 'per_million_tokens', got {json_type(unit)} {unit!r}"
            )
    else:
        warnings.append(
            "missing optional field 'unit' (expected 'per_million_tokens')"
        )

    if "models" not in document:
        errors.append("missing required object field 'models'")
    elif document["models"] is None:
        errors.append("models must not be null")
    elif not isinstance(document["models"], dict):
        errors.append(
            f"models must be an object, got {json_type(document['models'])}"
        )
    elif not document["models"]:
        errors.append("models must contain at least one model")
    else:
        models = document["models"]
        model_count = str(len(models))
        for model in sorted(models):
            if not model.strip():
                errors.append("model names must not be empty")
                continue
            entry = models[model]
            if entry is None:
                errors.append(
                    f"model {model!r}: entry must be an object, got null"
                )
                continue
            if not isinstance(entry, dict):
                errors.append(
                    f"model {model!r}: entry must be an object, got {json_type(entry)}"
                )
                continue
            for field in sorted(entry):
                if field not in MODEL_KEYS:
                    errors.append(
                        f"model {model!r}: unexpected field {field!r}"
                    )
            input_valid = False
            for field in ("input_per_mtok", "output_per_mtok"):
                if field not in entry:
                    errors.append(
                        f"model {model!r}: missing required field {field!r}"
                    )
                    continue
                valid = validate_rate(errors, model, field, entry[field])
                if field == "input_per_mtok":
                    input_valid = valid
            if "cached_input_per_mtok" in entry:
                cached_valid = validate_rate(
                    errors,
                    model,
                    "cached_input_per_mtok",
                    entry["cached_input_per_mtok"],
                )
                if (
                    cached_valid
                    and input_valid
                    and entry["cached_input_per_mtok"] > entry["input_per_mtok"]
                ):
                    errors.append(
                        f"model {model!r}: cached_input_per_mtok "
                        f"({entry['cached_input_per_mtok']}) must be <= "
                        f"input_per_mtok ({entry['input_per_mtok']})"
                    )

    return as_of_text, age_text, model_count, errors, warnings


def print_summary(path, as_of, age, max_age_days, models, errors, warnings):
    rows = [
        ("as_of", as_of),
        ("age_days", age),
        ("max_age_days", str(max_age_days)),
        ("models", models),
        ("errors", str(len(errors))),
        ("warnings", str(len(warnings))),
    ]
    width = max(len(key) for key, _ in rows)
    print(f"prices validation: {path}")
    for key, value in rows:
        print(f"{key:<{width}}  {value}")
    for warning in warnings:
        print(f"warning: {warning}")
    for error in errors:
        print(f"error: {error}")


def non_negative_int(raw):
    try:
        value = int(raw)
    except ValueError as err:
        raise argparse.ArgumentTypeError("must be an integer >= 0") from err
    if value < 0:
        raise argparse.ArgumentTypeError("must be an integer >= 0")
    return value


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Validate FERAL prices.json schema and freshness."
    )
    parser.add_argument(
        "path",
        nargs="?",
        default="prices.json",
        help="path to prices.json (default: prices.json)",
    )
    parser.add_argument(
        "--max-age-days",
        type=non_negative_int,
        default=90,
        help="maximum allowed age of as_of in days (default: 90)",
    )
    parser.add_argument(
        "--warn-only",
        action="store_true",
        help="report stale as_of as a warning instead of a failure",
    )
    args = parser.parse_args(argv)

    path = Path(args.path)
    today = datetime.now(timezone.utc).date()
    as_of = "n/a"
    age = "n/a"
    models = "n/a"
    errors = []
    warnings = []
    try:
        document = load_json(path)
    except OSError as err:
        errors.append(f"cannot read {path}: {err}")
    except ValueError as err:
        errors.append(str(err))
    else:
        as_of, age, models, errors, warnings = validate_document(
            document, today, args.max_age_days, args.warn_only
        )

    print_summary(path, as_of, age, args.max_age_days, models, errors, warnings)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
