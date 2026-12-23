#!/bin/sh
# One image, several roles. The role comes from LLMSEC_ROLE so that platforms
# which make per-service start commands awkward (most PaaS) only need an
# environment variable. Any explicit command still wins:
#   docker run llmsec/workers python -m llmsec_workers.exemplars list
set -e
if [ "$#" -gt 0 ]; then
  exec "$@"
fi
case "${LLMSEC_ROLE:-scorer}" in
  dispatcher)
    exec python -m llmsec_workers.dispatcher
    ;;
  scorer)
    # Seeding is idempotent (existing exemplars are left untouched), so it is
    # safe to run on every start where there is no separate init job.
    if [ "${LLMSEC_SEED_EXEMPLARS:-0}" = "1" ]; then
      python -m llmsec_workers.exemplars seed
    fi
    exec celery -A llmsec_workers.celery_app worker --loglevel INFO \
      --concurrency "${LLMSEC_CONCURRENCY:-4}"
    ;;
  *)
    echo "unknown LLMSEC_ROLE: ${LLMSEC_ROLE}" >&2
    exit 64
    ;;
esac
