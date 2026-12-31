from . import auth_service


def google_client_id(request):
    """仅将有效的公开 Web 客户端 ID 传给模板。"""
    return {"GOOGLE_CLIENT_ID": auth_service.google_client_id()}
