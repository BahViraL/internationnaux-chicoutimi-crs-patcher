# =============================================================================
# team-patcher run module (derived from crs-patcher-claude-code)
# =============================================================================
# RUN phase: receives PoVs, generates candidate patches with Claude Code, and
# validates them through the team patch gate (libCRS apply-patch-build ->
# run-pov for every PoV -> apply-patch-test) before one is published.
# =============================================================================

# These ARGs are required by the oss-crs framework template
ARG target_base_image
ARG crs_version

FROM team-patcher-base

# Install libCRS (CLI + Python package)
COPY --from=libcrs . /libCRS
RUN pip3 install /libCRS \
    && python3 -c "from libCRS.base import DataType; print('libCRS OK')"

# Install the patcher package and agents. Prompts, rules and schemas are read
# from TEAM_PATCHER_HOME at run time.
COPY pyproject.toml /opt/team-patcher/pyproject.toml
COPY patcher.py /opt/team-patcher/patcher.py
COPY agents/ /opt/team-patcher/agents/
COPY prompts/ /opt/team-patcher/prompts/
COPY rules/ /opt/team-patcher/rules/
COPY schemas/ /opt/team-patcher/schemas/
ENV TEAM_PATCHER_HOME=/opt/team-patcher
RUN pip3 install /opt/team-patcher \
    && python3 -c "import agents.team_patcher; print('team-patcher modules OK')"

CMD ["run_patcher"]
