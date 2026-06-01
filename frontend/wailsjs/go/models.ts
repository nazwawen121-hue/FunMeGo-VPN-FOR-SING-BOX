export namespace main {
	
	export class RuleEntry {
	    id: string;
	    target: string;
	    match_type: string;
	    proxy: boolean;
	    country_code: string;
	    country_name: string;
	    source: string;
	    remark: string;
	    created_at: string;
	    updated_at: string;
	
	    static createFrom(source: any = {}) {
	        return new RuleEntry(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.target = source["target"];
	        this.match_type = source["match_type"];
	        this.proxy = source["proxy"];
	        this.country_code = source["country_code"];
	        this.country_name = source["country_name"];
	        this.source = source["source"];
	        this.remark = source["remark"];
	        this.created_at = source["created_at"];
	        this.updated_at = source["updated_at"];
	    }
	}
	export class Entry {
	    id: string;
	    name: string;
	    source: string;
	    type: string;
	
	    static createFrom(source: any = {}) {
	        return new Entry(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.source = source["source"];
	        this.type = source["type"];
	    }
	}
	export class AppState {
	    entries: Entry[];
	    selected_entry_id: string;
	    selected_node_id: string;
	    mode: string;
	    proxy_domains: string;
	    direct_domains: string;
	    direct_countries: string;
	    proxy_all_apps: boolean;
	    auto_connect_on_start: boolean;
	    rules: RuleEntry[];
	
	    static createFrom(source: any = {}) {
	        return new AppState(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.entries = this.convertValues(source["entries"], Entry);
	        this.selected_entry_id = source["selected_entry_id"];
	        this.selected_node_id = source["selected_node_id"];
	        this.mode = source["mode"];
	        this.proxy_domains = source["proxy_domains"];
	        this.direct_domains = source["direct_domains"];
	        this.direct_countries = source["direct_countries"];
	        this.proxy_all_apps = source["proxy_all_apps"];
	        this.auto_connect_on_start = source["auto_connect_on_start"];
	        this.rules = this.convertValues(source["rules"], RuleEntry);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class ConnectPayload {
	    node_id: string;
	    mode: string;
	    proxy_domains: string;
	    direct_domains: string;
	    proxy_all_apps: boolean;
	
	    static createFrom(source: any = {}) {
	        return new ConnectPayload(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.node_id = source["node_id"];
	        this.mode = source["mode"];
	        this.proxy_domains = source["proxy_domains"];
	        this.direct_domains = source["direct_domains"];
	        this.proxy_all_apps = source["proxy_all_apps"];
	    }
	}
	
	export class NetSpeed {
	    up_kbs: number;
	    down_kbs: number;
	
	    static createFrom(source: any = {}) {
	        return new NetSpeed(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.up_kbs = source["up_kbs"];
	        this.down_kbs = source["down_kbs"];
	    }
	}
	export class Node {
	    id: string;
	    tag: string;
	    link: string;
	
	    static createFrom(source: any = {}) {
	        return new Node(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.tag = source["tag"];
	        this.link = source["link"];
	    }
	}
	
	export class SpeedResult {
	    node_id: string;
	    tag: string;
	    ms: number;
	    ok: boolean;
	    error: string;
	
	    static createFrom(source: any = {}) {
	        return new SpeedResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.node_id = source["node_id"];
	        this.tag = source["tag"];
	        this.ms = source["ms"];
	        this.ok = source["ok"];
	        this.error = source["error"];
	    }
	}
	export class Status {
	    running: boolean;
	    message: string;
	
	    static createFrom(source: any = {}) {
	        return new Status(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.running = source["running"];
	        this.message = source["message"];
	    }
	}
	export class WebBalanceData {
	    success: boolean;
	    message: string;
	    balance: Record<string, any>;
	
	    static createFrom(source: any = {}) {
	        return new WebBalanceData(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.message = source["message"];
	        this.balance = source["balance"];
	    }
	}
	export class WebBillingData {
	    success: boolean;
	    message: string;
	    records: any[];
	    total: number;
	    page: number;
	    per_page: number;
	
	    static createFrom(source: any = {}) {
	        return new WebBillingData(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.message = source["message"];
	        this.records = source["records"];
	        this.total = source["total"];
	        this.page = source["page"];
	        this.per_page = source["per_page"];
	    }
	}
	export class WebLoginResult {
	    success: boolean;
	    message: string;
	    token: string;
	    user: Record<string, any>;
	
	    static createFrom(source: any = {}) {
	        return new WebLoginResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.message = source["message"];
	        this.token = source["token"];
	        this.user = source["user"];
	    }
	}
	export class WebRechargeData {
	    success: boolean;
	    message: string;
	    records: any[];
	    total: number;
	    page: number;
	    per_page: number;
	
	    static createFrom(source: any = {}) {
	        return new WebRechargeData(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.message = source["message"];
	        this.records = source["records"];
	        this.total = source["total"];
	        this.page = source["page"];
	        this.per_page = source["per_page"];
	    }
	}
	export class WebResult {
	    success: boolean;
	    message: string;
	    content?: string;
	
	    static createFrom(source: any = {}) {
	        return new WebResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.message = source["message"];
	        this.content = source["content"];
	    }
	}
	export class WebSharedData {
	    success: boolean;
	    message: string;
	    servers: any[];
	    my_lines: any[];
	    my_mtproto_lines: any[];
	
	    static createFrom(source: any = {}) {
	        return new WebSharedData(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.success = source["success"];
	        this.message = source["message"];
	        this.servers = source["servers"];
	        this.my_lines = source["my_lines"];
	        this.my_mtproto_lines = source["my_mtproto_lines"];
	    }
	}

}

