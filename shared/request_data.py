def read_request_fields(request, allowed_fields: tuple[str, ...]) -> tuple[dict, str | None]:
    request_params = getattr(request, "params", {})
    query_fields = {
        field: request_params.get(field)
        for field in allowed_fields
        if request_params.get(field) is not None
    }
    if getattr(request, "method", "POST").upper() != "POST":
        return query_fields, None

    try:
        body = request.get_json()
    except ValueError:
        if query_fields:
            return query_fields, None
        return {}, "Cuerpo JSON inválido."

    if not isinstance(body, dict):
        return {}, "El cuerpo debe ser un objeto JSON."
    return {**body, **query_fields}, None
