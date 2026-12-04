from rag_engine import (
    load_knowledge_documents,
    chunk_knowledge_documents
)


# LOAD DOCUMENTS

documents = load_knowledge_documents()

print("\nKNOWLEDGE BASE DOCUMENTS")
print("=" * 50)

for document in documents:

    print("Source:", document.metadata["source"])
    print("Category:", document.metadata["category"])
    print("Characters:", len(document.page_content))
    print("-" * 50)


# GENERATE CHUNKS

chunks = chunk_knowledge_documents(documents)

print("\nCHUNKING SUMMARY")
print("=" * 50)

print("Total Documents:", len(documents))
print("Total Chunks:", len(chunks))


# INSPECT FIRST CHUNK

assert len(documents) == 5
assert len(chunks) > 0

first_chunk = chunks[0]

print("\nFIRST CHUNK")
print("=" * 50)

print(first_chunk.page_content)

print("\nMETADATA:")
print(first_chunk.metadata)


# AUTOMATED VERIFICATION

assert all(
    len(chunk.page_content) <= 500
    for chunk in chunks
)

assert all(
    "source" in chunk.metadata
    and "category" in chunk.metadata
    and "start_index" in chunk.metadata
    for chunk in chunks
)

print("\nAll document processing tests passed!")