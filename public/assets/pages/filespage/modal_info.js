import assert from "../../lib/assert.js";
import { qs } from "../../lib/dom.js";
import rxjs from "../../lib/rx.js";
import { info } from "./model_files.js";
import prettyBytes from "../../lib/vendor/pretty-bytes/index.js";

const $tmpl = createElement("tr", `
    <th scope="row">Name</th>
    <td>John Doe</td>
`);

/**
 * Create markings list element
 * @param {string[]} markings markings data
 * @param {string} type type of the component (e.g., "file", "directory")
 * @returns {HTMLElement}
 */
function createMarkinsElement(markings, type) {
    const $list = createElement("div");
    $list.classList.add("component_markings");
    for (const marking of markings) {
        const $span = createElement("span", marking);
        $span.classList.add("marking");
        $span.setAttribute("title", `This ${type} is marked as ${marking}`);
        $list.appendChild($span);
    }
    return $list;
}

export default async function(render, { path }) {
    const $modal = createElement("div", `
        <span>${nameFromPath(path)}</span>
        <table class="center full-width">
            <tbody>
                <tr><td colspan="2">&nbsp;</td></tr>
                <tr><td colspan="2">&nbsp;</td></tr>
                <tr><td colspan="2">&nbsp;</td></tr>
            </tbody>
        </table>
    `);
    $modal.classList.add("component_info");
    render($modal);

    await info(path).pipe(
        // rxjs.delay(15000), // simulate loading
        rxjs.map(({ results }) => {
            const attributes = results?.attributes || [];
            const markings = results?.markings || [];
            const $container = qs($modal, "tbody");
            let kind = "directory";
            const rows = [];
            // insert a table row for each attribute
            for (const { name, description, value } of attributes) {
                const $tr = assert.type($tmpl, HTMLElement).cloneNode(true);
                const $th = qs($tr, "th");
                const $td = qs($tr, "td");
                $th.innerText = description;
                switch (name) {
                case "size_bytes":
                    $td.innerText = prettyBytes(value);
                    break;
                case "kind":
                    kind = value;
                    $td.innerText = value;
                    break;
                case "last_modified":
                    $td.innerText = new Date(value * 1000).toLocaleString();
                    break;
                default:
                    $td.innerText = value || "";
                }
                rows.push($tr);
            }
            $container.replaceChildren(...rows);
            if (markings.length > 0) {
                const $markings = createMarkinsElement(markings, kind);
                $modal.appendChild($markings);
            }
            return null;
        }),
    ).toPromise();
}

function nameFromPath(path) {
    const parts = path.split("/");
    if (parts[parts.length - 1] === "") {
        return parts[parts.length - 2];
    }
    return parts[parts.length - 1];
}

/**
 * @param {string} type div, span, etc.
 * @param {string} innerHTML inner HTML content
 * @returns {HTMLElement}
 */
function createElement(type, innerHTML = "") {
    const $n = window.document.createElement(type);
    $n.innerHTML = innerHTML;
    return $n;
}
