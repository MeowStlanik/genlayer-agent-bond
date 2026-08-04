from pathlib import Path
import importlib.util, inspect, sys, traceback
root=Path(__file__).parent
files=sorted(root.glob("test_*.py")); passed=failed=0
for path in files:
    spec=importlib.util.spec_from_file_location(path.stem,path); mod=importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    for name,obj in sorted(vars(mod).items()):
        if name.startswith("test_") and callable(obj):
            try: obj(); print(f"PASS {name}"); passed+=1
            except Exception:
                print(f"FAIL {name}"); traceback.print_exc(); failed+=1
print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
