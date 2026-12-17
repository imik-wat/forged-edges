# Environment of the artefacts of "Forged Token Events and Address Clustering on Optimistic Rollups":
# the Python version of the runs of record (3.11.13) and the pinned requirements.
#
# Build:
#   docker build -t forged-edges .
# Level 1, recount the result files from the data record (no network needed):
#   docker run --rm --network none -v <data record>:/data:ro -v "$PWD/out":/out forged-edges
# Any script runs the same way, for example:
#   docker run --rm forged-edges python -I papers/forged-edges/scripts/self_authorization.py --help
# Level 2 (README.md) needs the network, a HyperSync token for the log fetchers
# (-e HYPERSYNC_BEARER_TOKEN) and, for the scripts that read Transfer logs, the corpus mounted at
# /work/data/raw/hypersync. On a Linux host, add --user "$(id -u):$(id -g)" so that files written to
# mounted directories belong to the host user.

FROM python:3.11.13-slim-bookworm@sha256:86adf8dbadc3d6e82ee5dd2c74bec2e1c2467cdad47886280501df722372d2e1

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN useradd --create-home --uid 1000 analyst && mkdir -p /work /data /out && chown analyst /work /out
WORKDIR /work

COPY requirements.txt .
RUN pip install --only-binary=:all: -r requirements.txt

COPY --chown=analyst:analyst . .
USER analyst

CMD ["python", "-I", "papers/forged-edges/verification/recount_from_pairs.py", \
     "--pairs-dir", "/data", "--results-dir", "papers/forged-edges/results", \
     "--out", "/out/recount_report.json"]
