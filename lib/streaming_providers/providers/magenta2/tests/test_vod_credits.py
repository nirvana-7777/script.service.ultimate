from streaming_providers.providers.magenta2.vod_credits import parse_person_lane_items
from streaming_providers.providers.magenta2.vod_manager import VodManager
from streaming_providers.base.models.vod import VodItem
from streaming_providers.base.models.pricing import AccessType


def _items():
    return [
        {"fullName": "Jonathan Sobol", "id": "gnp_494898", "role": "Regie",
         "image": {"href": "http://a/1.jpg"}},
        {"fullName": "Tim Roth", "id": "gnp_62592", "role": "Besetzung",
         "characterName": "The Padre", "backgroundImage": {"href": "http://a/2.jpg"}},
        {"firstName": "Valeria", "lastName": "Henriquez", "id": "gnp_1211239",
         "role": "Besetzung", "characterName": "Lena"},
        {"fullName": "Tim Roth", "id": "gnp_62592", "role": "Besetzung", "characterName": "The Padre"},
        {"fullName": "Unknown role", "id": "gnp_1", "role": "Kamera"},
        {"fullName": "Bad id", "id": "x", "role": "Besetzung"},
    ]


def test_parse_person_lane_buckets_and_dedup():
    out = parse_person_lane_items(_items())
    assert [p.name for p in out["directors"]] == ["Jonathan Sobol"]
    assert [p.name for p in out["cast"]] == ["Tim Roth", "Valeria Henriquez"]
    assert out["cast"][0].character_name == "The Padre"
    assert out["cast"][0].image == "http://a/2.jpg"       # backgroundImage fallback
    assert out["directors"][0].character_name is None
    assert out["writers"] == [] and out["producers"] == []


def test_vod_item_derives_plain_credit_strings():
    out = parse_person_lane_items(_items())
    item = VodItem.create_movie(
        name="x", content_id="c", provider="magenta2",
        cast_details=out["cast"], directors_details=out["directors"],
    )
    assert item.cast == ["Tim Roth", "Valeria Henriquez"]
    assert item.director == "Jonathan Sobol"
    assert item.to_dict()["cast_details"][0]["id"] == "gnp_62592"


def _vm():
    return VodManager(object(), "magenta2")


def test_flatrate_partner_gives_svod_pricing_and_window():
    info = {
        "partners": [{
            "partnerName": "MagentaTV+", "partnerId": "mt-mgm",
            "partnerValidFrom": "2020-01-01T00:00:00+01:00",
            "partnerValidTo": "2099-12-31T23:59:00+01:00",
        }],
        "validTo": "2099-12-31T23:59:00+01:00",
        "audioLanguageCodes": ["deu"], "closedCaptionLanguageCodes": ["deu"],
        "childProtectionLevel": 12, "communityRatingStars": 0.0,
    }
    vm = _vm()
    pricing = vm._parse_pricing_from_vod_details({"content": {"contentInformation": info}})
    assert pricing.access_type == AccessType.SVOD
    assert pricing.required_tiers == ["MagentaTV+"]
    kw = vm._map_content_information(info)
    assert "available_until" not in kw          # open-ended sentinel dropped
    assert kw["available_from"].year in (2019, 2020)
    assert kw["min_age"] == 12
    assert "community_rating" not in kw          # 0.0 = unrated
    kinds = [(t.kind, t.language, t.is_accessible) for t in kw["media_tracks"]]
    assert ("audio", "deu", None) in kinds and ("subtitle", "deu", True) in kinds
