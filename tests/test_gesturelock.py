import pytest
import mobile.gesturelock as mod

CASES = [
    ("gsl_type_verify", (1,)),
    ("gsl_error_lock", (1,)),
    ("gsl_persist_boot", (1,)),
    ("gsl_relative_path", (1,)),
    ("gsl_recover_level", (1,)),
    ("gsl_safe_hint", (1,)),
    ("load_gesturelock", (1,)),
    ("build_gesturelock", (1,)),
    ("render_gesturelock", (1,)),
    ("validate_gesturelock", (1,)),
    ("metrics_gesturelock", (1,)),
    ("audit_gesturelock", (1,)),
    ("fallback_gesturelock", (1,)),
    ("determinism_gesturelock", (1,)),
    ("replay_gesturelock", (1,)),
]

@pytest.mark.parametrize("fn_name,args", CASES)
def test_contract(fn_name, args):
    fn = getattr(mod, fn_name)
    assert fn(*args) is not None
