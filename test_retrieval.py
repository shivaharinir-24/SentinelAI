from security_models import SecurityReport

from rag_engine import (
    generate_retrieval_query,
    retrieve_relevant_knowledge,
    format_retrieved_context
)


# CREATE TEST SECURITY EVENT

record = SecurityReport(
    username="admin",
    failed_attempts=10,
    threat_level="High"
)


# GENERATE RETRIEVAL QUERY

query = generate_retrieval_query(record)

print("\nGENERATED RETRIEVAL QUERY")
print("=" * 50)
print(query)


# RETRIEVE RELEVANT KNOWLEDGE

documents = retrieve_relevant_knowledge(
    query=query,
    k=3
)

print("\nRETRIEVAL SUMMARY")
print("=" * 50)

print("Retrieved Chunks:", len(documents))


# DISPLAY RETRIEVED DOCUMENTS

for index, document in enumerate(documents, start=1):

    print(f"\nDOCUMENT {index}")
    print("Source:", document.metadata["source"])
    print("Category:", document.metadata["category"])
    print("Content:")
    print(document.page_content)
    print("-" * 50)


# FORMAT RETRIEVED CONTEXT

context = format_retrieved_context(documents)

print("\nFORMATTED RAG CONTEXT")
print("=" * 50)
print(context)


# AUTOMATED VERIFICATION

assert len(documents) == 3

assert len(context.strip()) > 0

assert all(
    "source" in document.metadata
    for document in documents
)

assert all(
    document.metadata["source"] in context
    for document in documents
)

print("\nAll retrieval tests passed!")
print("Semantic search successful!")
print("RAG context generated successfully!")