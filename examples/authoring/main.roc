app [Context, program] { pf: platform "../../platform/main.roc" }

import pf.Html
import pf.Url
import pf.Web
import generated/About
import generated/DishDetail
import generated/Menu
import generated/Routes

DishRecord : {
	id : U64,
	name : Str,
	price : U32,
	spicy : Bool,
	kitchen : { section : Str },
}

Context : {
	title : Str,
	dishes : List(DishRecord),
}

program = { init!, respond!, shutdown! }

init! : () => Try(Context, [InitFailed(Str)])
init! = || Ok(sample_context)

respond! : Web.Request, Context => Try(Web.Response, [RequestFailed(Str)])
respond! = |request, ctx| Ok(route_response(request.method, request.target, ctx))

shutdown! : Context => {}
shutdown! = |_ctx| {}

sample_context : Context
sample_context = {
	title: "Daily Kitchen <Specials>",
	dishes: [
		{ id: 1, name: "Roux & Herb Soup", price: 120, spicy: Bool.False, kitchen: { section: "Potager" } },
		{ id: 2, name: "Chili \"Fire\" Noodles", price: 185, spicy: Bool.True, kitchen: { section: "Saucier" } },
	],
}

find_dish : List(DishRecord), U64 -> Try(DishRecord, [NotFound])
find_dish = |dishes, target_id|
	match dishes.find_first(|d| d.id == target_id) {
		Ok(dish) => Ok(dish)
		Err(_) => Err(NotFound)
	}

route_response : Str, Str, Context -> Web.Response
route_response = |method, target, ctx|
	match Routes.match_request(method, target) {
		Matched(Home) => {
			page = Menu.render({
				title: ctx.title,
				notice: Html.element("strong", [], [Html.text("Fresh today & local")]),
				dishes: ctx.dishes.map(|d| { id: d.id, name: d.name, price: d.price, spicy: d.spicy }),
			})
			Html.ok(page)
		}
		Matched(About) => {
			page = About.render({
				heading: "About <Our Kitchen>",
				open: Bool.True,
				hours: "11:00–22:00",
				highlights: ["Seasonal menu", "Escaped & typed templates"],
			})
			Web.html(200, Html.to_str(page))
		}
		Matched(DishNew) =>
			Web.text(200, "New dish form")
		Matched(DishShow({ id })) =>
			match find_dish(ctx.dishes, id) {
				Ok(dish) => Html.ok(DishDetail.render({ title: dish.name, dish }))
				Err(NotFound) => Web.text(404, "Dish not found")
			}
		Matched(DishUpdate({ id })) =>
			Web.text(200, "Updated dish ${id.to_str()}")
		Matched(DishRow({ id })) =>
			match find_dish(ctx.dishes, id) {
				Ok(dish) => Html.ok(Menu.Row.fragment(dish))
				Err(NotFound) => Web.text(404, "Dish not found")
			}
		Matched(Archive({ year, month, published })) => {
			flag = if published {
				"published"
			} else {
				"draft"
			}
			Web.text(200, "Archive ${year.to_str()}-${month.to_str()} (${flag})")
		}
		Matched(StaticAsset({ path })) =>
			Web.text(200, "Asset: ${path}")
		Matched(AdminDashboard) =>
			Web.text(200, "Admin dashboard")
		Matched(AdminDishDelete({ id })) =>
			Web.text(200, "Deleted dish ${id.to_str()}")
		NotFound =>
			Web.text(404, "Not found")
		MethodNotAllowed({ allowed }) =>
			Web.reply(405, Routes.method_not_allowed_headers(allowed), Str.to_utf8("Method not allowed"))
	}

body_str : Web.Response -> Str
body_str = |resp|
	match resp {
		Buffered(msg) => Str.from_utf8_lossy(msg.body)
		_ => ""
	}

status_of : Web.Response -> U16
status_of = |resp|
	match resp {
		Buffered(msg) => msg.status
		_ => 0
	}

header_of : Web.Response, Str -> Try(Str, [NotFound])
header_of = |resp, name|
	match resp {
		Buffered(msg) => {
			found = msg.headers.find_first(|h| h.name.caseless_ascii_equals(name)) ? |_| NotFound
			Ok(found.value)
		}
		_ => Err(NotFound)
	}

# End-to-end pure handler expectations
expect {
	target = Routes.href_with_query(DishShow({ id: 2 }), [{ key: "return to", value: "/café?q=a+b&n=1#top" }])
	Routes.match_request("GET", target) == Matched(DishShow({ id: 2 })) and
		Url.query_param_from_target(target, "return to") == Ok("/café?q=a+b&n=1#top")
}
expect status_of(route_response("GET", "/", sample_context)) == 200
expect Str.contains(body_str(route_response("GET", "/", sample_context)), "<h1>Daily Kitchen &lt;Specials&gt;</h1>") == Bool.True
expect Str.contains(body_str(route_response("GET", "/", sample_context)), "<strong>Fresh today &amp; local</strong>") == Bool.True
expect Str.contains(body_str(route_response("GET", "/", sample_context)), "2 dishes on today's menu.") == Bool.True
expect Str.contains(body_str(route_response("GET", "/", sample_context)), "<a href=\"/dishes/2\">Chili &quot;Fire&quot; Noodles</a> <em>(spicy)</em>") == Bool.True
expect Str.contains(body_str(route_response("GET", "/", sample_context)), "<span class=\"price\">185 kr</span>") == Bool.True

# Inferred view template
expect status_of(route_response("GET", "/about", sample_context)) == 200
expect Str.contains(body_str(route_response("GET", "/about", sample_context)), "<h1>About &lt;Our Kitchen&gt;</h1>") == Bool.True
expect Str.contains(body_str(route_response("GET", "/about", sample_context)), "<li>Escaped &amp; typed templates</li>") == Bool.True

# Standalone fragment rendering
expect status_of(route_response("GET", "/dishes/1/row", sample_context)) == 200
expect body_str(route_response("GET", "/dishes/1/row", sample_context)) == "<li id=\"dish-1\"><a href=\"/dishes/1\">Roux &amp; Herb Soup</a> — <span class=\"price\">120 kr</span></li>"

# Static-over-param precedence & typed params
expect body_str(route_response("GET", "/dishes/new", sample_context)) == "New dish form"
expect status_of(route_response("GET", "/dishes/2", sample_context)) == 200
expect Str.contains(body_str(route_response("GET", "/dishes/2", sample_context)), "<p>Station: Saucier</p>") == Bool.True
expect Str.contains(body_str(route_response("GET", "/dishes/2", sample_context)), "action=\"/dishes/2\"") == Bool.True
expect body_str(route_response("POST", "/dishes/2", sample_context)) == "Updated dish 2"
expect body_str(route_response("GET", "/archive/-2026/12/true", sample_context)) == "Archive -2026-12 (published)"
expect body_str(route_response("GET", "/static/css/app.css", sample_context)) == "Asset: css/app.css"
expect body_str(route_response("GET", "/admin", sample_context)) == "Admin dashboard"
expect body_str(route_response("DELETE", "/admin/dishes/2", sample_context)) == "Deleted dish 2"

# 404 Not Found (unmatched path and unparseable typed param)
expect status_of(route_response("GET", "/does-not-exist", sample_context)) == 404
expect status_of(route_response("GET", "/dishes/not-a-number", sample_context)) == 404

# 405 Method Not Allowed with exact Allow header
expect status_of(route_response("DELETE", "/dishes/2", sample_context)) == 405
expect header_of(route_response("DELETE", "/dishes/2", sample_context), "allow") == Ok("GET, POST")
expect status_of(route_response("GET", "/admin/dishes/2", sample_context)) == 405
expect header_of(route_response("GET", "/admin/dishes/2", sample_context), "allow") == Ok("DELETE")
