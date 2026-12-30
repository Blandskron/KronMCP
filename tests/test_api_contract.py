"""T2-11 / G5: el contrato OpenAPI v1 está fijado y un cambio incompatible hace fallar la CI."""

import copy
import json

from api.contract import BASELINE_PATH, breaking_changes, generate_schema


def test_openapi_baseline_matches_live_schema_and_has_no_breaking_changes() -> None:
    baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
    current = generate_schema()

    assert current["openapi"] == "3.1.0"
    assert len(current["paths"]) >= 24
    assert breaking_changes(baseline, current) == []
    # Cualquier cambio aditivo consciente debe quedar reflejado en api/openapi.json para revisarlo.
    assert current == baseline


def test_breaking_changes_detector_catches_every_incompatible_change() -> None:
    baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))

    # 1. Eliminar una ruta existente
    dropped_path = copy.deepcopy(baseline)
    del dropped_path["paths"]["/api/v1/organizations/{org_id}/servers/"]
    assert any("ruta eliminada" in msg for msg in breaking_changes(baseline, dropped_path))

    # 2. Eliminar un método HTTP existente
    dropped_method = copy.deepcopy(baseline)
    del dropped_method["paths"]["/api/v1/organizations/{org_id}/servers/{server_id}/"]["delete"]
    assert any("método eliminado" in msg for msg in breaking_changes(baseline, dropped_method))

    # 3. Añadir un nuevo campo obligatorio a una petición
    new_required = copy.deepcopy(baseline)
    new_required["components"]["schemas"]["ServerCreate"]["required"].append("region")
    assert any(
        "nuevos campos obligatorios" in msg for msg in breaking_changes(baseline, new_required)
    )

    # 4. Restringir un enum de entrada
    narrowed_enum = copy.deepcopy(baseline)
    narrowed_enum["components"]["schemas"]["RoleEnum"]["enum"].remove("viewer")
    assert any(
        "valores admitidos eliminados" in msg for msg in breaking_changes(baseline, narrowed_enum)
    )

    # 5. Eliminar un campo de respuesta
    dropped_field = copy.deepcopy(baseline)
    del dropped_field["components"]["schemas"]["Server"]["properties"]["has_credential"]
    assert any(
        "campo de salida eliminado" in msg for msg in breaking_changes(baseline, dropped_field)
    )

    # 6. Cambiar el tipo de un campo de respuesta
    wrong_type = copy.deepcopy(baseline)
    wrong_type["components"]["schemas"]["Server"]["properties"]["has_credential"]["type"] = "string"
    assert any(
        "tipo de salida incompatible" in msg for msg in breaking_changes(baseline, wrong_type)
    )

    # 7. Eliminar una respuesta 2xx
    dropped_201 = copy.deepcopy(baseline)
    del dropped_201["paths"]["/api/v1/organizations/{org_id}/servers/"]["post"]["responses"]["201"]
    assert any("respuesta 201 eliminada" in msg for msg in breaking_changes(baseline, dropped_201))

    # 8. Añadir un parámetro de consulta obligatorio
    new_param = copy.deepcopy(baseline)
    new_param["paths"]["/api/v1/organizations/{org_id}/audit/"]["get"]["parameters"].append(
        {"in": "query", "name": "since", "required": True, "schema": {"type": "string"}}
    )
    assert any(
        "nuevo parámetro obligatorio" in msg for msg in breaking_changes(baseline, new_param)
    )


def test_breaking_changes_detector_allows_backwards_compatible_additions() -> None:
    baseline = json.loads(BASELINE_PATH.read_text(encoding="utf-8"))
    evolved = copy.deepcopy(baseline)

    # Nueva ruta, campo opcional de entrada, campo de salida y query param opcional
    evolved["paths"]["/api/v1/organizations/{org_id}/future-hooks/"] = {
        "get": {"responses": {"200": {"description": "ok"}}}
    }
    evolved["components"]["schemas"]["ServerCreate"]["properties"]["notes"] = {"type": "string"}
    evolved["components"]["schemas"]["Server"]["properties"]["health"] = {"type": "string"}
    evolved["paths"]["/api/v1/organizations/{org_id}/audit/"]["get"]["parameters"].append(
        {"in": "query", "name": "action", "required": False, "schema": {"type": "string"}}
    )

    assert breaking_changes(baseline, evolved) == []
