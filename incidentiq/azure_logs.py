"""Read-only Azure Log Analytics connector for IncidentIQ."""
from datetime import timedelta


def fetch_workspace_logs(workspace_id, query):
    """Run a read-only Log Analytics query using the signed-in Azure identity."""
    if not workspace_id or not query:
        return None, "Workspace ID and KQL query are required."

    try:
        from azure.identity import DefaultAzureCredential
        from azure.monitor.query import LogsQueryClient, LogsQueryStatus
    except ImportError:
        return None, "Azure packages are missing. Run: py -m pip install -r requirements.txt"

    credential = None
    client = None
    try:
        credential = DefaultAzureCredential()
        client = LogsQueryClient(credential)
        response = client.query_workspace(
            workspace_id=workspace_id,
            query=query,
            timespan=timedelta(hours=1),
            server_timeout=60,
        )

        if response.status == LogsQueryStatus.SUCCESS:
            tables = response.tables
        elif response.status == LogsQueryStatus.PARTIAL:
            tables = response.partial_data
        else:
            return None, f"Azure query failed: {getattr(response, 'message', 'Unknown query error')}"

        lines = []
        for table in tables:
            names = [getattr(column, "name", str(column)) for column in table.columns]
            for row in table.rows:
                values = [f"{names[i]}={value}" for i, value in enumerate(row) if i < len(names)]
                lines.append(" | ".join(values))

        if not lines:
            return None, "Azure query completed, but no log rows were returned for the last hour."
        return "\n".join(lines[:500]), f"Fetched {min(len(lines), 500)} log row(s) from Azure Log Analytics."
    except Exception as exc:
        return None, (
            "Could not query Azure Log Analytics. Sign in with 'az login' and ensure your "
            "identity has Log Analytics Reader access to this workspace. Details: "
            f"{exc}"
        )
    finally:
        if client is not None:
            client.close()
        if credential is not None:
            credential.close()
