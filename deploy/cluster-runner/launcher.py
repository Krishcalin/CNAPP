"""The overwatch-cluster-runner image's entrypoint. Python runs in isolated mode (-I), which
keeps the script's directory, PYTHONPATH and user site-packages off sys.path, so the one
directory the runner's own modules live in is added here, explicitly, and nothing else."""
import sys

sys.path.insert(0, "/opt/overwatch")

from engine.cnapp_cluster_runner import main  # noqa: E402

sys.exit(main())
