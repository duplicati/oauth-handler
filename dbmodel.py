import datetime

from google.cloud import ndb

class AuthToken(ndb.Model):
    """Representation of a stored authid"""
    user_id = ndb.StringProperty(required=True)
    blob = ndb.TextProperty(required=True)
    expires = ndb.DateTimeProperty(required=True, tzinfo=datetime.timezone.utc)
    service = ndb.StringProperty(required=True)


class FetchToken(ndb.Model):
    """Legacy fetch token, only kept so the cleanup job can remove the remaining ones"""
    authid = ndb.StringProperty(required=False)
    token = ndb.StringProperty(required=True)
    expires = ndb.DateTimeProperty(required=True, tzinfo=datetime.timezone.utc)
    fetched = ndb.BooleanProperty(required=True)


class StateToken(ndb.Model):
    """Representation of a stored state token"""
    service = ndb.StringProperty(required=True)
    expires = ndb.DateTimeProperty(required=True, tzinfo=datetime.timezone.utc)
    # Not used anymore, kept so existing entries can be loaded
    fetchtoken = ndb.StringProperty(required=False)
    version = ndb.IntegerProperty(required=False)
    opener = ndb.StringProperty(required=False, indexed=False)
    # Random value that is only given to the browser that started the login
    browser_nonce = ndb.StringProperty(required=False, indexed=False)


@ndb.transactional()
def insert_new_authtoken(keyid, user_id, blob, expires, service):
    entry = AuthToken.get_by_id(keyid)
    if entry is None:
        entry = AuthToken(id=keyid, user_id=user_id, blob=blob, expires=expires, service=service)
        entry.put()
        return entry
    else:
        return None


@ndb.transactional(xg=True)
def insert_new_statetoken(token, service, version, opener=None, browser_nonce=None, lifetime_seconds=5 * 60):
    entry = StateToken.get_by_id(token)
    if entry is None:
        tokenversion = None
        try:
            tokenversion = int(version)
        except:
            pass

        entry = StateToken(
            id=token,
            service=service,
            expires=datetime.datetime.utcnow() + datetime.timedelta(seconds=lifetime_seconds),
            version=tokenversion,
            opener=opener,
            browser_nonce=browser_nonce)

        entry.put()
        return entry
    else:
        return None