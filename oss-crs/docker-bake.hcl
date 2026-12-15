# =============================================================================
# team-patcher Docker Bake Configuration (derived from crs-patcher-claude-code)
# =============================================================================
#
# Builds the CRS base image with Claude Code CLI and Python dependencies.
#
# Usage:
#   docker buildx bake prepare
# =============================================================================

variable "REGISTRY" {
  # `localhost` makes an accidental `prepare --publish` fail without a local
  # registry instead of targeting an upstream namespace. Override explicitly
  # only when publishing an intentionally owned image.
  default = "localhost"
}

variable "VERSION" {
  default = "latest"
}

variable "CLAUDE_CODE_CLI_VERSION" {
  default = "2.1.168"
}

function "tags" {
  params = [name]
  result = [
    "${REGISTRY}/${name}:${VERSION}",
    "${REGISTRY}/${name}:latest",
    "${name}:latest"
  ]
}

# -----------------------------------------------------------------------------
# Groups
# -----------------------------------------------------------------------------

group "default" {
  targets = ["prepare"]
}

group "prepare" {
  targets = ["team-patcher-base"]
}

# -----------------------------------------------------------------------------
# Base Image
# -----------------------------------------------------------------------------

target "team-patcher-base" {
  context    = "."
  dockerfile = "oss-crs/base.Dockerfile"
  tags       = tags("team-patcher-base")
  args = {
    CLAUDE_CODE_CLI_VERSION = CLAUDE_CODE_CLI_VERSION
  }
}
