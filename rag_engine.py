
import hashlib

from pathlib import Path

from langchain_core.documents import Document
from langchain_text_splitters import RecursiveCharacterTextSplitter
from langchain_openai import OpenAIEmbeddings
from langchain_chroma import Chroma

from logger_config import get_logger
from security_models import SecurityReport


# ==================================================
# LOGGER AND DIRECTORY CONFIGURATION
# ==================================================

logger = get_logger(__name__)

BASE_DIR = Path(__file__).resolve().parent

KNOWLEDGE_DIR = BASE_DIR / "knowledge_base"

VECTOR_DIR = BASE_DIR / "vector_store"

COLLECTION_NAME = "sentinelai_knowledge"

EMBEDDING_MODEL = "text-embedding-3-small"


# ==================================================
# LOAD KNOWLEDGE DOCUMENTS
# ==================================================

def load_knowledge_documents() -> list[Document]:

    documents = []

    for file_path in sorted(KNOWLEDGE_DIR.glob("*.txt")):

        content = file_path.read_text(encoding="utf-8")

        if not content.strip():

            logger.warning(
                "Empty knowledge document skipped: %s",
                file_path.name
            )

            continue

        document = Document(
            page_content=content,
            metadata={
                "source": file_path.name,
                "category": file_path.stem
            }
        )

        documents.append(document)

    logger.info(
        "Loaded %d knowledge documents",
        len(documents)
    )

    return documents


# ==================================================
# DOCUMENT CHUNKING
# ==================================================

def chunk_knowledge_documents(
    documents: list[Document]
) -> list[Document]:

    text_splitter = RecursiveCharacterTextSplitter(
        chunk_size=500,
        chunk_overlap=100,
        add_start_index=True
    )

    chunks = text_splitter.split_documents(documents)

    logger.info(
        "Generated %d chunks from %d documents",
        len(chunks),
        len(documents)
    )

    return chunks


# ==================================================
# INITIALIZE EMBEDDING MODEL
# ==================================================

def initialize_embeddings() -> OpenAIEmbeddings:

    embeddings = OpenAIEmbeddings(
        model=EMBEDDING_MODEL
    )

    return embeddings


# ==================================================
# GENERATE DETERMINISTIC CHUNK ID
# ==================================================

def generate_chunk_id(chunk: Document) -> str:

    chunk_content = (
        chunk.metadata["source"]
        + str(chunk.metadata["start_index"])
        + chunk.page_content
    )

    chunk_id = hashlib.sha256(
        chunk_content.encode("utf-8")
    ).hexdigest()

    return chunk_id


# ==================================================
# LOAD PERSISTENT VECTOR STORE
# ==================================================

def load_vector_store() -> Chroma:

    embeddings = initialize_embeddings()

    vector_store = Chroma(
        collection_name=COLLECTION_NAME,
        embedding_function=embeddings,
        persist_directory=str(VECTOR_DIR)
    )

    logger.info(
        "Vector store loaded successfully"
    )

    return vector_store


# ==================================================
# CREATE OR UPDATE VECTOR STORE
# ==================================================

def create_vector_store(
    chunks: list[Document]
) -> Chroma:

    if not chunks:

        raise ValueError(
            "No knowledge chunks available"
        )

    VECTOR_DIR.mkdir(
        parents=True,
        exist_ok=True
    )

    vector_store = load_vector_store()

    # Generate deterministic IDs

    chunk_mapping = {
        generate_chunk_id(chunk): chunk
        for chunk in chunks
    }

    current_ids = set(chunk_mapping.keys())

    # Retrieve existing vector IDs

    existing_data = vector_store.get(
        include=[]
    )

    existing_ids = set(
        existing_data["ids"]
    )

    # Identify new, existing and outdated chunks

    new_ids = current_ids - existing_ids

    unchanged_ids = current_ids & existing_ids

    outdated_ids = existing_ids - current_ids

    logger.info(
        "Vector indexing summary: "
        "new=%d, unchanged=%d, outdated=%d",
        len(new_ids),
        len(unchanged_ids),
        len(outdated_ids)
    )

    # Generate embeddings only for new chunks

    if new_ids:

        ordered_new_ids = sorted(new_ids)

        new_chunks = [
            chunk_mapping[chunk_id]
            for chunk_id in ordered_new_ids
        ]

        vector_store.add_documents(
            documents=new_chunks,
            ids=ordered_new_ids
        )

        logger.info(
            "Generated embeddings for %d new chunks",
            len(new_chunks)
        )

    else:

        logger.info(
            "No new chunks detected. "
            "Existing embeddings reused."
        )

    # Remove outdated vectors after adding new ones

    if outdated_ids:

        vector_store.delete(
            ids=sorted(outdated_ids)
        )

        logger.info(
            "Removed %d outdated vectors",
            len(outdated_ids)
        )

    # Verify final vector store

    final_data = vector_store.get(
        include=[]
    )

    final_ids = set(final_data["ids"])

    if final_ids != current_ids:

        raise RuntimeError(
            "Vector store synchronization failed"
        )

    logger.info(
        "Vector store synchronized successfully "
        "with %d chunks",
        len(final_ids)
    )

    return vector_store


# ==================================================
# RETRIEVE RELEVANT KNOWLEDGE
# ==================================================

def retrieve_relevant_knowledge(
    query: str,
    k: int = 3
) -> list[Document]:

    if not query.strip():

        raise ValueError(
            "Search query cannot be empty"
        )

    vector_store = load_vector_store()

    relevant_documents = (
        vector_store.similarity_search(
            query=query,
            k=k
        )
    )

    logger.info(
        "Retrieved %d relevant knowledge chunks",
        len(relevant_documents)
    )

    return relevant_documents


# ==================================================
# GENERATE RETRIEVAL QUERY
# ==================================================

def generate_retrieval_query(
    record: SecurityReport
) -> str:

    query = (
        f"Authentication security event involving "
        f"{record.failed_attempts} failed login attempts "
        f"with an initial {record.threat_level} threat level. "
        f"Relevant attack indicators, risk assessment, "
        f"investigation and mitigation recommendations."
    )

    return query


# ==================================================
# FORMAT RETRIEVED CONTEXT
# ==================================================

def format_retrieved_context(
    documents: list[Document]
) -> str:

    context_sections = []

    for index, document in enumerate(
        documents,
        start=1
    ):

        source = document.metadata.get(
            "source",
            "Unknown"
        )

        section = (
            f"KNOWLEDGE SOURCE {index}: {source}\n"
            f"{document.page_content}"
        )

        context_sections.append(section)

    return "\n\n".join(context_sections)
