"""E2EECS Phase 1 Setup."""

from src.common.parameters import E2EECSParameters, make_parameters


def setup(security_parameter: int) -> E2EECSParameters:
    """Run E2EECS Phase 1 Setup and return public system parameters pp."""

    return make_parameters(security_parameter)
