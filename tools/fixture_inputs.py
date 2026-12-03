import re
import sys
from pathlib import Path


def strip_comments(source):
    return re.sub(r"//[^\n]*", "", source)


def globals_of(source):
    found = {}
    for name, value in re.findall(r"global\s+([A-Z0-9_]+)\s*:\s*Field\s*=\s*([^;]+);", source):
        found[name] = value.strip()
    return found


def body_of(source, signature):
    start = source.find(signature)
    if start < 0:
        return None
    depth = 0
    for index in range(source.index("{", start), len(source)):
        if source[index] == "{":
            depth += 1
        elif source[index] == "}":
            depth -= 1
            if depth == 0:
                return source[start:index + 1]
    return None


def call_args(text, callee):
    match = re.search(r"\b" + callee + r"\s*\(", text)
    if not match:
        return None
    depth = 1
    index = match.end()
    start = index
    while depth:
        if text[index] == "(":
            depth += 1
        elif text[index] == ")":
            depth -= 1
        index += 1
    return [arg.strip() for arg in text[start:index - 1].split(",") if arg.strip()]


def params_of(source, name):
    match = re.search(r"fn\s+" + name + r"\s*\(([^)]*)\)", source)
    return [param.split(":")[0].strip() for param in match.group(1).split(",") if param.strip()]


def resolve(expression, constants):
    if expression in constants:
        return resolve(constants[expression], constants)
    if re.fullmatch(r"0x[0-9a-fA-F]+|[0-9]+", expression):
        return expression
    raise ValueError(f"cannot resolve {expression}")


def fixture_inputs(circuit_dir):
    main_source = strip_comments((circuit_dir / "src/main.nr").read_text())
    test_source = strip_comments((circuit_dir / "src/tests.nr").read_text())
    constants = globals_of(test_source)
    main_params = params_of(main_source, "main")
    happy = body_of(test_source, "fn matches_fixture()")
    args = call_args(happy, "main")
    if args is None:
        fixture_args = call_args(body_of(test_source, "fn run_fixture()"), "run_main")
        run_main_params = params_of(test_source, "run_main")
        bound = dict(zip(run_main_params, fixture_args))
        args = [bound[arg] for arg in call_args(body_of(test_source, "fn run_main("), "main")]
    if len(args) != len(main_params):
        raise ValueError(f"{circuit_dir.name}: {len(args)} args for {len(main_params)} params")
    return [(param, resolve(arg, constants)) for param, arg in zip(main_params, args)]


def main():
    circuit_dir = Path(sys.argv[1])
    for name, value in fixture_inputs(circuit_dir):
        print(f'{name} = "{value}"')


if __name__ == "__main__":
    main()
