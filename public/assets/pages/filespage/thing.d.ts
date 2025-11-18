export function init();

type File = {
    name: string;
    type: "file" | "directory" | string;
    size: number;
    time: number;
    offline?: boolean;
    with_markings?: boolean;
}

type ThingOptions = {
    path?: string;
    loading?: boolean;
    offline?: boolean;
    link?: string;
    view?: string;
    search?: string;
    n?: number;
    permissions?: Record<any, any>;
} & Partial<File>;

export function createThing(options: ThingOptions): HTMLElement;