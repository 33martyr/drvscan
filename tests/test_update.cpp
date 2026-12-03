#include <doctest/doctest.h>
#include "update.h"
#include "blocklist.h"
#include <nlohmann/json.hpp>
#include <string>

using namespace drvscan;

static const char* kFeed = R"([
  { "Category": "vulnerable driver", "Tags": ["capcom.sys"],
    "KnownVulnerableSamples": [
      { "SHA256": "DA6CA1FB539F825CA0F012ED6976BAF57EF9C70143B7A1E88B4650BF7A925E24", "MD5": "x" },
      { "SHA256": "  da6ca1fb539f825ca0f012ed6976baf57ef9c70143b7a1e88b4650bf7a925e24 " },
      { "SHA256": "not-a-hash" },
      { "MD5": "only-md5" }
    ] },
  { "Category": "malicious", "Tags": ["evil.sys", "alias.sys"],
    "KnownVulnerableSamples": [
      { "SHA256": "1111111111111111111111111111111111111111111111111111111111111111", "Filename": "evil_v2.sys" }
    ] },
  { "Category": "vulnerable driver",
    "KnownVulnerableSamples": [
      { "SHA256": "2222222222222222222222222222222222222222222222222222222222222222" }
    ] },
  "garbage",
  { "Category": "vulnerable driver", "Tags": ["nosamples.sys"] }
])";

TEST_CASE("ConvertLolDriversFeed: normalises, dedupes and maps fields") {
    std::string err;
    auto out = ConvertLolDriversFeed(nlohmann::json::parse(kFeed), "2026-12-03", err, 1);
    REQUIRE(err.empty());
    CHECK(out["schema_version"] == "0.2.0");
    CHECK(out["version"] == "2026.12.03");
    CHECK(out["snapshot_date"] == "2026-12-03");
    CHECK(out["is_sample"] == false);
    CHECK(out["sources"] == nlohmann::json::array({"loldrivers.io"}));

    const auto& d = out["drivers"];
    REQUIRE(d.size() == 3); // upper/lower/whitespace duplicate collapsed, invalid and missing hashes skipped
    CHECK(d[0]["sha256"] == "da6ca1fb539f825ca0f012ed6976baf57ef9c70143b7a1e88b4650bf7a925e24");
    CHECK(d[0]["filename"] == "capcom.sys");
    CHECK(d[0]["category"] == "vulnerable");
    CHECK(d[1]["filename"] == "evil_v2.sys"); // sample Filename wins over the entry tag
    CHECK(d[1]["category"] == "malicious");
    CHECK(d[2]["filename"] == "unknown");      // no tags
    for (const auto& e : d) CHECK(e["source"] == "loldrivers.io");
}

TEST_CASE("ConvertLolDriversFeed: output loads through the scanner's loader") {
    std::string err;
    auto out = ConvertLolDriversFeed(nlohmann::json::parse(kFeed), "2026-12-03", err, 1);
    REQUIRE(err.empty());
    std::string loadErr;
    Blocklist bl = Blocklist::LoadFromJson(out, loadErr);
    CHECK(loadErr.empty());
    CHECK_FALSE(bl.isSample());
    CHECK(bl.hashCount() == 3);
    auto* hit = bl.FindHash("DA6CA1FB539F825CA0F012ED6976BAF57EF9C70143B7A1E88B4650BF7A925E24");
    REQUIRE(hit != nullptr);
    CHECK(hit->fileName == "capcom.sys");
}

TEST_CASE("ConvertLolDriversFeed: rejects non-array and too-small feeds") {
    std::string err;
    auto out = ConvertLolDriversFeed(nlohmann::json::parse(R"({"drivers": []})"), "2026-12-03", err, 1);
    CHECK(out.is_null());
    CHECK_FALSE(err.empty());

    err.clear();
    out = ConvertLolDriversFeed(nlohmann::json::parse(kFeed), "2026-12-03", err); // default minimum 100
    CHECK(out.is_null());
    CHECK(err.find("only 3") != std::string::npos);
}
