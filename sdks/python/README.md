# baton-sdk (Python)

Dependency-free Python client for Baton, for agent frameworks (LangGraph, CrewAI, OpenAI Agents SDK, AutoGen,
custom pipelines) that want typed, signed, auditable handoffs between agents and people.

```bash
pip install "baton-sdk[signing] @ git+https://github.com/RK905/baton#subdirectory=sdks/python"
```

```python
from baton_sdk import PacketBuilder, BatonClient, render_for_agent
from baton_sdk.packet import sign_packet

packet = (PacketBuilder("Vector DB evaluation", "Compared 3 options; pgvector wins on ops cost.", agent="research-agent")
          .fact("pgvector HNSW recall@10 = 0.97 on our eval set", "query", "eval/run-42")
          .decision("Use pgvector", "Already on Postgres; recall sufficient", ["Pinecone", "Weaviate"], ["f1"])
          .next("Create the embeddings table migration")
          .to("team:platform")
          .build())
packet = sign_packet(packet, open("agent-key.pem", "rb").read())   # optional; org policy may require it

client = BatonClient()                       # BATON_SERVER + BATON_API_KEY from env
up = client.upload_packet(packet)

# …in the next agent:
received = client.get_packet(up["id"])["packet"]
prompt_context = render_for_agent(received)  # fenced as untrusted data
```

Run tests: `cd sdks/python && PYTHONPATH=src python -m unittest discover tests`.
