#!/usr/bin/env python3
"""
Agentic SOC Platform - Command Line Interface

A comprehensive CLI for managing and interacting with the Agentic SOC Platform.
"""

import argparse
import asyncio
import json
import os
import sys
from datetime import datetime
from pathlib import Path
from typing import Optional

import httpx
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.syntax import Syntax
from rich import print as rprint

# Add parent directory to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent))

console = Console()

# Configuration
API_BASE_URL = os.environ.get("SOC_API_URL", "http://localhost:8000")
API_KEY = os.environ.get("SOC_API_KEY", "")


class SOCClient:
    """HTTP client for SOC API."""
    
    def __init__(self, base_url: str, api_key: str = ""):
        self.base_url = base_url.rstrip("/")
        self.headers = {"Content-Type": "application/json"}
        if api_key:
            self.headers["X-API-Key"] = api_key
    
    async def get(self, endpoint: str, params: dict = None) -> dict:
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.get(
                f"{self.base_url}{endpoint}",
                headers=self.headers,
                params=params
            )
            response.raise_for_status()
            return response.json()
    
    async def post(self, endpoint: str, data: dict = None) -> dict:
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.post(
                f"{self.base_url}{endpoint}",
                headers=self.headers,
                json=data
            )
            response.raise_for_status()
            return response.json()
    
    async def put(self, endpoint: str, data: dict = None) -> dict:
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.put(
                f"{self.base_url}{endpoint}",
                headers=self.headers,
                json=data
            )
            response.raise_for_status()
            return response.json()
    
    async def delete(self, endpoint: str) -> dict:
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.delete(
                f"{self.base_url}{endpoint}",
                headers=self.headers
            )
            response.raise_for_status()
            return response.json() if response.content else {}


client = SOCClient(API_BASE_URL, API_KEY)


# =============================================================================
# Alert Commands
# =============================================================================

async def cmd_alerts_list(args):
    """List alerts with optional filters."""
    params = {}
    if args.severity:
        params["severity"] = args.severity
    if args.status:
        params["status"] = args.status
    if args.limit:
        params["limit"] = args.limit
    
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        progress.add_task(description="Fetching alerts...", total=None)
        alerts = await client.get("/alerts", params)
    
    if not alerts.get("alerts"):
        console.print("[yellow]No alerts found.[/yellow]")
        return
    
    table = Table(title="Alerts", show_header=True, header_style="bold magenta")
    table.add_column("ID", style="dim", width=36)
    table.add_column("Title", width=40)
    table.add_column("Severity", width=12)
    table.add_column("Status", width=15)
    table.add_column("Source", width=15)
    table.add_column("Detected", width=20)
    
    severity_colors = {
        "critical": "red bold",
        "high": "red",
        "medium": "yellow",
        "low": "blue",
        "informational": "dim"
    }
    
    for alert in alerts["alerts"]:
        severity = alert.get("severity", "unknown")
        table.add_row(
            alert.get("id", "")[:36],
            alert.get("title", "")[:40],
            f"[{severity_colors.get(severity, 'white')}]{severity}[/]",
            alert.get("status", "unknown"),
            alert.get("source", "unknown")[:15],
            alert.get("detected_at", "")[:19]
        )
    
    console.print(table)
    console.print(f"\n[dim]Total: {alerts.get('total', len(alerts['alerts']))} alerts[/dim]")


async def cmd_alerts_get(args):
    """Get details of a specific alert."""
    alert = await client.get(f"/alerts/{args.alert_id}")
    
    console.print(Panel(
        Syntax(json.dumps(alert, indent=2, default=str), "json", theme="monokai"),
        title=f"Alert: {alert.get('title', 'Unknown')}",
        border_style="blue"
    ))


async def cmd_alerts_acknowledge(args):
    """Acknowledge an alert."""
    result = await client.post(f"/alerts/{args.alert_id}/acknowledge")
    console.print(f"[green]✓ Alert {args.alert_id} acknowledged[/green]")


async def cmd_alerts_resolve(args):
    """Resolve an alert."""
    data = {"resolution": args.resolution} if args.resolution else {}
    result = await client.post(f"/alerts/{args.alert_id}/resolve", data)
    console.print(f"[green]✓ Alert {args.alert_id} resolved[/green]")


# =============================================================================
# Investigation Commands
# =============================================================================

async def cmd_investigations_list(args):
    """List investigations."""
    params = {}
    if args.status:
        params["status"] = args.status
    if args.limit:
        params["limit"] = args.limit
    
    investigations = await client.get("/investigations", params)
    
    if not investigations.get("investigations"):
        console.print("[yellow]No investigations found.[/yellow]")
        return
    
    table = Table(title="Investigations", show_header=True, header_style="bold cyan")
    table.add_column("ID", style="dim", width=36)
    table.add_column("Title", width=40)
    table.add_column("Status", width=15)
    table.add_column("Priority", width=12)
    table.add_column("Started", width=20)
    
    for inv in investigations["investigations"]:
        table.add_row(
            inv.get("id", "")[:36],
            inv.get("title", "")[:40],
            inv.get("status", "unknown"),
            inv.get("priority", "unknown"),
            inv.get("started_at", "")[:19]
        )
    
    console.print(table)


async def cmd_investigations_create(args):
    """Create a new investigation."""
    data = {
        "title": args.title,
        "description": args.description,
        "priority": args.priority or "medium"
    }
    if args.alert_ids:
        data["alert_ids"] = args.alert_ids.split(",")
    
    result = await client.post("/investigations", data)
    console.print(f"[green]✓ Investigation created: {result.get('id')}[/green]")


# =============================================================================
# Playbook Commands
# =============================================================================

async def cmd_playbooks_list(args):
    """List available playbooks."""
    playbooks = await client.get("/playbooks")
    
    if not playbooks.get("playbooks"):
        console.print("[yellow]No playbooks found.[/yellow]")
        return
    
    table = Table(title="Playbooks", show_header=True, header_style="bold green")
    table.add_column("ID", style="dim", width=36)
    table.add_column("Name", width=30)
    table.add_column("Category", width=20)
    table.add_column("Enabled", width=10)
    table.add_column("Executions", width=12)
    
    for pb in playbooks["playbooks"]:
        enabled = "✓" if pb.get("enabled") else "✗"
        enabled_style = "green" if pb.get("enabled") else "red"
        table.add_row(
            pb.get("id", "")[:36],
            pb.get("name", "")[:30],
            pb.get("category", "")[:20],
            f"[{enabled_style}]{enabled}[/]",
            str(pb.get("execution_count", 0))
        )
    
    console.print(table)


async def cmd_playbooks_execute(args):
    """Execute a playbook."""
    data = {}
    if args.context:
        data["context"] = json.loads(args.context)
    if args.alert_id:
        data["alert_id"] = args.alert_id
    
    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        progress.add_task(description="Executing playbook...", total=None)
        result = await client.post(f"/playbooks/{args.playbook_id}/execute", data)
    
    console.print(f"[green]✓ Playbook execution started: {result.get('execution_id')}[/green]")
    console.print(f"   Status: {result.get('status')}")


# =============================================================================
# Threat Intel Commands
# =============================================================================

async def cmd_ti_lookup(args):
    """Look up an IOC in threat intelligence."""
    result = await client.get(f"/threat-intel/lookup/{args.ioc_type}/{args.value}")
    
    if not result.get("found"):
        console.print(f"[yellow]No threat intelligence found for {args.value}[/yellow]")
        return
    
    console.print(Panel(
        Syntax(json.dumps(result, indent=2, default=str), "json", theme="monokai"),
        title=f"Threat Intel: {args.value}",
        border_style="red"
    ))


async def cmd_ti_feeds_status(args):
    """Show threat intel feed status."""
    status = await client.get("/threat-intel/feeds/status")
    
    table = Table(title="Threat Intel Feeds", show_header=True, header_style="bold red")
    table.add_column("Feed", width=30)
    table.add_column("Status", width=12)
    table.add_column("IOC Count", width=12)
    table.add_column("Last Update", width=20)
    
    for feed in status.get("feeds", []):
        status_icon = "✓" if feed.get("status") == "active" else "✗"
        status_style = "green" if feed.get("status") == "active" else "red"
        table.add_row(
            feed.get("name", "")[:30],
            f"[{status_style}]{status_icon} {feed.get('status')}[/]",
            str(feed.get("ioc_count", 0)),
            feed.get("last_update", "")[:19]
        )
    
    console.print(table)


# =============================================================================
# Detection Commands
# =============================================================================

async def cmd_rules_list(args):
    """List detection rules."""
    rules = await client.get("/detection/rules")
    
    if not rules.get("rules"):
        console.print("[yellow]No detection rules found.[/yellow]")
        return
    
    table = Table(title="Detection Rules", show_header=True, header_style="bold yellow")
    table.add_column("ID", style="dim", width=36)
    table.add_column("Name", width=35)
    table.add_column("Type", width=12)
    table.add_column("Severity", width=12)
    table.add_column("Enabled", width=10)
    table.add_column("Triggers", width=10)
    
    for rule in rules["rules"]:
        enabled = "✓" if rule.get("enabled") else "✗"
        enabled_style = "green" if rule.get("enabled") else "red"
        table.add_row(
            rule.get("id", "")[:36],
            rule.get("name", "")[:35],
            rule.get("rule_type", "")[:12],
            rule.get("severity", "")[:12],
            f"[{enabled_style}]{enabled}[/]",
            str(rule.get("trigger_count", 0))
        )
    
    console.print(table)


async def cmd_rules_test(args):
    """Test a detection rule against sample data."""
    data = {"sample_data": json.loads(args.sample_data)}
    result = await client.post(f"/detection/rules/{args.rule_id}/test", data)
    
    if result.get("matched"):
        console.print(f"[green]✓ Rule matched![/green]")
    else:
        console.print(f"[yellow]Rule did not match.[/yellow]")
    
    if result.get("details"):
        console.print(Panel(
            Syntax(json.dumps(result["details"], indent=2), "json", theme="monokai"),
            title="Match Details"
        ))


# =============================================================================
# System Commands
# =============================================================================

async def cmd_health(args):
    """Check system health."""
    try:
        health = await client.get("/health")
        
        overall = health.get("status", "unknown")
        overall_style = "green" if overall == "healthy" else "red" if overall == "unhealthy" else "yellow"
        
        console.print(Panel(
            f"[{overall_style}]System Status: {overall.upper()}[/]",
            title="Agentic SOC Platform Health"
        ))
        
        if health.get("components"):
            table = Table(show_header=True, header_style="bold")
            table.add_column("Component", width=20)
            table.add_column("Status", width=12)
            table.add_column("Details", width=40)
            
            for name, status in health["components"].items():
                status_str = status.get("status", "unknown") if isinstance(status, dict) else str(status)
                status_style = "green" if status_str == "healthy" else "red"
                details = status.get("details", "") if isinstance(status, dict) else ""
                table.add_row(name, f"[{status_style}]{status_str}[/]", str(details)[:40])
            
            console.print(table)
            
    except Exception as e:
        console.print(f"[red]✗ Health check failed: {e}[/red]")


async def cmd_stats(args):
    """Show platform statistics."""
    stats = await client.get("/stats")
    
    console.print(Panel(
        Syntax(json.dumps(stats, indent=2, default=str), "json", theme="monokai"),
        title="Platform Statistics"
    ))


async def cmd_agents_status(args):
    """Show agent status."""
    status = await client.get("/agents/status")
    
    table = Table(title="Agent Status", show_header=True, header_style="bold blue")
    table.add_column("Agent", width=20)
    table.add_column("Status", width=12)
    table.add_column("Tasks", width=10)
    table.add_column("Last Active", width=20)
    
    for agent in status.get("agents", []):
        status_str = agent.get("status", "unknown")
        status_style = "green" if status_str == "running" else "red" if status_str == "error" else "yellow"
        table.add_row(
            agent.get("name", "")[:20],
            f"[{status_style}]{status_str}[/]",
            str(agent.get("pending_tasks", 0)),
            agent.get("last_active", "")[:19]
        )
    
    console.print(table)


# =============================================================================
# Main Entry Point
# =============================================================================

def main():
    parser = argparse.ArgumentParser(
        description="Agentic SOC Platform CLI",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s alerts list --severity critical
  %(prog)s alerts get abc123
  %(prog)s playbooks execute pb-001 --alert-id alert-123
  %(prog)s ti lookup ip 192.168.1.1
  %(prog)s health
        """
    )
    parser.add_argument("--api-url", default=API_BASE_URL, help="API base URL")
    parser.add_argument("--api-key", default=API_KEY, help="API key")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output")
    
    subparsers = parser.add_subparsers(title="commands", dest="command")
    
    # Alerts commands
    alerts_parser = subparsers.add_parser("alerts", help="Alert management")
    alerts_sub = alerts_parser.add_subparsers(dest="subcommand")
    
    alerts_list = alerts_sub.add_parser("list", help="List alerts")
    alerts_list.add_argument("--severity", choices=["critical", "high", "medium", "low", "informational"])
    alerts_list.add_argument("--status", choices=["new", "triaged", "investigating", "resolved", "closed"])
    alerts_list.add_argument("--limit", type=int, default=50)
    alerts_list.set_defaults(func=cmd_alerts_list)
    
    alerts_get = alerts_sub.add_parser("get", help="Get alert details")
    alerts_get.add_argument("alert_id", help="Alert ID")
    alerts_get.set_defaults(func=cmd_alerts_get)
    
    alerts_ack = alerts_sub.add_parser("acknowledge", help="Acknowledge alert")
    alerts_ack.add_argument("alert_id", help="Alert ID")
    alerts_ack.set_defaults(func=cmd_alerts_acknowledge)
    
    alerts_resolve = alerts_sub.add_parser("resolve", help="Resolve alert")
    alerts_resolve.add_argument("alert_id", help="Alert ID")
    alerts_resolve.add_argument("--resolution", help="Resolution notes")
    alerts_resolve.set_defaults(func=cmd_alerts_resolve)
    
    # Investigations commands
    inv_parser = subparsers.add_parser("investigations", help="Investigation management")
    inv_sub = inv_parser.add_subparsers(dest="subcommand")
    
    inv_list = inv_sub.add_parser("list", help="List investigations")
    inv_list.add_argument("--status", choices=["open", "in_progress", "pending_review", "closed"])
    inv_list.add_argument("--limit", type=int, default=50)
    inv_list.set_defaults(func=cmd_investigations_list)
    
    inv_create = inv_sub.add_parser("create", help="Create investigation")
    inv_create.add_argument("title", help="Investigation title")
    inv_create.add_argument("--description", help="Description")
    inv_create.add_argument("--priority", choices=["critical", "high", "medium", "low"])
    inv_create.add_argument("--alert-ids", help="Comma-separated alert IDs")
    inv_create.set_defaults(func=cmd_investigations_create)
    
    # Playbooks commands
    pb_parser = subparsers.add_parser("playbooks", help="Playbook management")
    pb_sub = pb_parser.add_subparsers(dest="subcommand")
    
    pb_list = pb_sub.add_parser("list", help="List playbooks")
    pb_list.set_defaults(func=cmd_playbooks_list)
    
    pb_exec = pb_sub.add_parser("execute", help="Execute playbook")
    pb_exec.add_argument("playbook_id", help="Playbook ID")
    pb_exec.add_argument("--alert-id", help="Associated alert ID")
    pb_exec.add_argument("--context", help="JSON context data")
    pb_exec.set_defaults(func=cmd_playbooks_execute)
    
    # Threat Intel commands
    ti_parser = subparsers.add_parser("ti", help="Threat intelligence")
    ti_sub = ti_parser.add_subparsers(dest="subcommand")
    
    ti_lookup = ti_sub.add_parser("lookup", help="Look up IOC")
    ti_lookup.add_argument("ioc_type", choices=["ip", "domain", "url", "hash", "email"])
    ti_lookup.add_argument("value", help="IOC value")
    ti_lookup.set_defaults(func=cmd_ti_lookup)
    
    ti_feeds = ti_sub.add_parser("feeds", help="Feed status")
    ti_feeds.set_defaults(func=cmd_ti_feeds_status)
    
    # Detection commands
    rules_parser = subparsers.add_parser("rules", help="Detection rules")
    rules_sub = rules_parser.add_subparsers(dest="subcommand")
    
    rules_list = rules_sub.add_parser("list", help="List rules")
    rules_list.set_defaults(func=cmd_rules_list)
    
    rules_test = rules_sub.add_parser("test", help="Test rule")
    rules_test.add_argument("rule_id", help="Rule ID")
    rules_test.add_argument("sample_data", help="JSON sample data")
    rules_test.set_defaults(func=cmd_rules_test)
    
    # System commands
    health_parser = subparsers.add_parser("health", help="System health check")
    health_parser.set_defaults(func=cmd_health)
    
    stats_parser = subparsers.add_parser("stats", help="Platform statistics")
    stats_parser.set_defaults(func=cmd_stats)
    
    agents_parser = subparsers.add_parser("agents", help="Agent status")
    agents_parser.set_defaults(func=cmd_agents_status)
    
    # Parse and execute
    args = parser.parse_args()
    
    if args.api_url:
        global client
        client = SOCClient(args.api_url, args.api_key or API_KEY)
    
    if not args.command:
        parser.print_help()
        return
    
    if hasattr(args, "func"):
        try:
            asyncio.run(args.func(args))
        except httpx.HTTPStatusError as e:
            console.print(f"[red]API Error: {e.response.status_code} - {e.response.text}[/red]")
            sys.exit(1)
        except httpx.RequestError as e:
            console.print(f"[red]Connection Error: {e}[/red]")
            sys.exit(1)
        except Exception as e:
            console.print(f"[red]Error: {e}[/red]")
            if args.verbose:
                import traceback
                traceback.print_exc()
            sys.exit(1)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
