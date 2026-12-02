"""Run the local Vigilo MCP server over stdio."""
from src.vigilo_mcp.server import mcp


if __name__ == "__main__":
    mcp.run()
