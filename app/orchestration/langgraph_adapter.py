"""LangGraph scheduling adapter over the reference agent operations.

Observation and analysis invoke independent states of one compiled graph. The
reference bounded queue connects them, preserving nonblocking ingestion and
the same cancellation, ownership, policy locking and cleanup semantics.
"""
from typing import TypedDict

from app.models import NetworkEvent, Finding
from app.orchestration.asyncio_orchestrator import Orchestrator


class PipelineState(TypedDict, total=False):
    phase: str
    event: NetworkEvent
    queued: float
    accepted: bool
    finding: Finding | None


class LangGraphOrchestrator(Orchestrator):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        try:
            from langgraph.graph import END, START, StateGraph
            from langsmith.run_helpers import tracing_context
        except ImportError as error:
            raise RuntimeError("LangGraph adapter requires the M8 dependencies from requirements.txt") from error
        self.tracing_context = tracing_context

        async def observe(state):
            return {"accepted": await super(LangGraphOrchestrator, self).observe_event(state["event"])}

        async def analyze(state):
            return {"finding": await super(LangGraphOrchestrator, self).analyze_event(state["event"], state["queued"])}

        async def enforce(state):
            await super(LangGraphOrchestrator, self).enforce_finding(state.get("finding"))
            return {}

        graph = StateGraph(PipelineState)
        graph.add_node("graph_observer", observe)
        graph.add_node("threat_analysis", analyze)
        graph.add_node("enforcement", enforce)
        graph.add_conditional_edges(START, lambda state: state["phase"],
            {"observe": "graph_observer", "analyze": "threat_analysis"})
        graph.add_edge("graph_observer", END)
        graph.add_edge("threat_analysis", "enforcement")
        graph.add_edge("enforcement", END)
        self.workflow = graph.compile()  # No checkpoint replay or retries of kernel mutations.

    async def _invoke(self, state):
        # No cloud tracing, credentials or language model are required.
        with self.tracing_context(enabled=False):
            return await self.workflow.ainvoke(state, config={"recursion_limit": 8, "callbacks": []})

    async def observe_event(self, event):
        return (await self._invoke({"phase": "observe", "event": event}))["accepted"]

    async def process_analysis(self, event, queued):
        await self._invoke({"phase": "analyze", "event": event, "queued": queued})
