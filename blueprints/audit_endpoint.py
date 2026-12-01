import json

import azure.functions as func

from blueprints.get_full_audit import ejecutar_inventario_concurrente
from shared.request_data import read_request_fields

bp_audit = func.Blueprint()
SUPPORTED_FILTERS = {
    "all",
    "riesgo",
    "no_administrados",
    "sin_propietario",
}


@bp_audit.route(
    route="get-full-audit",
    auth_level=func.AuthLevel.FUNCTION,
    methods=["GET", "POST"],
)
def get_full_audit(req: func.HttpRequest) -> func.HttpResponse:
    fields, error = read_request_fields(req, ("filter", "search", "limit"))
    if error:
        return _json_response({"status": "ERROR", "message": error}, 400)

    filtro = str(fields.get("filter", "all")).strip().lower() or "all"
    search_term = str(fields.get("search", "")).strip()
    try:
        limit = int(fields.get("limit", 100))
    except (TypeError, ValueError):
        return _json_response(
            {"status": "ERROR", "message": "'limit' debe ser un entero."},
            400,
        )
    if limit < 1:
        return _json_response(
            {"status": "ERROR", "message": "'limit' debe ser mayor que cero."},
            400,
        )
    if filtro not in SUPPORTED_FILTERS:
        return _json_response(
            {
                "status": "ERROR",
                "message": "filter debe ser all, riesgo, no_administrados o sin_propietario.",
            },
            400,
        )

    audit = ejecutar_inventario_concurrente(
        filtro=filtro,
        search_term=search_term,
        limit=limit,
    )
    if "error" in audit:
        status_code = 400 if "filter debe ser" in audit["error"] else 502
        return _json_response(
            {
                "status": "ERROR",
                "message": audit["error"],
                "estadoCobertura": "PARCIAL",
                "fuentes": audit.get("fuentes", {}),
            },
            status_code,
        )

    return _json_response({
        "status": "SUCCESS",
        "respuestaEjecutiva": audit["respuestaEjecutiva"],
        "estadoCobertura": audit["estadoCobertura"],
        "fuentes": audit["fuentes"],
        "metricasGlobales": audit["metricasGlobales"],
        "metricasAgentMap": audit["metricasAgentMap"],
        "distribucionPorPlataforma": audit["distribucionPorPlataforma"],
        "totalInventario": audit["totalInventario"],
        "totalFiltrados": audit["totalFiltrados"],
        "tiempoRespuestaSegundos": audit["tiempoRespuestaSegundos"],
        "agentes": audit["agentes"],
    })


def _json_response(payload: dict, status_code: int = 200) -> func.HttpResponse:
    return func.HttpResponse(
        json.dumps(payload, ensure_ascii=False),
        status_code=status_code,
        mimetype="application/json",
    )
