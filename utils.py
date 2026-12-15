from identities import normalize_public_key

user_states = {}


def update_user_state(user_id, state):
    user_states[normalize_public_key(user_id)] = state


def get_user_state(user_id):
    return user_states.get(normalize_public_key(user_id), None)


def send_message(message, destination, interface):
    interface.queue_message(normalize_public_key(destination), message)

def get_node_info(interface, name_or_key):
    query = name_or_key.casefold()
    matches = []
    for contact in interface.contacts.values():
        key = normalize_public_key(contact['public_key'])
        name = contact.get('adv_name', '')
        if key == query or name.casefold() == query:
            matches.append({'public_key': key, 'name': name})
    return matches


def get_contact_name(public_key, interface):
    key = normalize_public_key(public_key)
    contact = interface.contacts.get(key)
    if contact:
        return contact.get('adv_name') or key[:12]
    return key[:12]
