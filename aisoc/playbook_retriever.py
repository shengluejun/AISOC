import os

PLAYBOOK_DIR = "playbooks"

def load_playbooks():

    playbooks = {}

    for filename in os.listdir(PLAYBOOK_DIR):

        if not filename.endswith(".md"):
            continue

        path = os.path.join(
            PLAYBOOK_DIR,
            filename
        )

        with open(path, "r", encoding="utf-8") as file:
            content = file.read()

        playbooks[filename] = content

    return playbooks

def search_playbooks(query):

    playbooks = load_playbooks()

    query_words = query.lower().split()

    results = []

    for filename, content in playbooks.items():

        searchable_text = (
            filename + " " + content
        ).lower()

        score = 0

        for word in query_words:

            if word in searchable_text:
                score += 1

        if score > 0:
            results.append({
                "filename": filename,
                "score": score,
                "content": content

            })

    results.sort(

        key=lambda item: item["score"],
        reverse=True
    )

    return results[:2]

