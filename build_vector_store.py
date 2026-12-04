from rag_engine import (
    load_knowledge_documents,
    chunk_knowledge_documents,
    create_vector_store,
    load_vector_store
)


def main():

    print("\nBUILDING SENTINELAI VECTOR DATABASE")
    print("=" * 50)

    # Load knowledge documents
    documents = load_knowledge_documents()

    print("Documents loaded:", len(documents))

    # Generate chunks
    chunks = chunk_knowledge_documents(documents)

    print("Chunks generated:", len(chunks))

    # Generate embeddings and store vectors
    vector_store = create_vector_store(chunks)

    stored_data = vector_store.get()

    print("Vectors stored:", len(stored_data["ids"]))

    assert len(stored_data["ids"]) == len(chunks)

    # Reload persistent vector database
    reloaded_store = load_vector_store()

    reloaded_data = reloaded_store.get()

    print("Vectors reloaded:", len(reloaded_data["ids"]))

    assert set(stored_data["ids"]) == set(
        reloaded_data["ids"]
    )

    print("\nAll vector database tests passed!")
    print("Persistent vector storage verified!")
    print("SentinelAI knowledge base indexed successfully!")


if __name__ == "__main__":
    main()