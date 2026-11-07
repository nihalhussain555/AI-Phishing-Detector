# Render reads this file for a dashboard-created Python service; render.yaml
# carries the same command for a blueprint-created one. Change both together.
#
# One worker, three threads: the classifier plus numpy/scikit-learn sit at a
# few hundred megabytes, and a free Render instance has 512 MB, so a second
# worker would be a second copy of the model and an out-of-memory kill. The
# threads cover what a scan actually waits on - the target's own HTTP
# response - while --timeout stays above the app's own per-scan budget in
# services/scan_service.py, so a slow scan is cut short by the application
# that can explain why rather than by the server that cannot.
web: gunicorn app:app --bind 0.0.0.0:$PORT --workers 1 --threads 3 --worker-class gthread --timeout 120 --graceful-timeout 30 --keep-alive 5 --access-logfile - --error-logfile -
